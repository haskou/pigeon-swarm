// SPDX-License-Identifier: AGPL-3.0-only

// Package putcheck holds the cases that prove an e2e Kademlia server validates
// what it stores like an Amino server (ADR 0010 S8-2, S8-5).
//
// The cases send PUT_VALUE requests on the wire, so the server's validator
// decides (the client of go-libp2p-kad-dht would refuse a bad record itself and
// never send it). Each refusal has an accepted twin built the same way.
package putcheck

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/ipfs/boxo/ipns"
	"github.com/ipfs/boxo/path"
	pb "github.com/libp2p/go-libp2p-kad-dht/pb"
	recpb "github.com/libp2p/go-libp2p-record/pb"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"

	"pigeon-e2e-kad-dht/kadwire"
)

// IPNSLimit is the largest serialized IPNS record an Amino server accepts (ADR 0010 S8-5).
const IPNSLimit = 10240

// Result is the outcome of every case, by case name, in the order they ran.
type Result struct {
	Names  []string
	Passed map[string]bool
}

// Failed lists the cases that failed.
func (r *Result) Failed() []string {
	var failed []string
	for _, name := range r.Names {
		if !r.Passed[name] {
			failed = append(failed, name)
		}
	}
	return failed
}

type checker struct {
	client *kadwire.Client
	out    io.Writer
	result Result
}

// Run executes every case against the server of client and prints one line per
// case to out: `PUT-CHECK PASS <case>` or `PUT-CHECK FAIL <case>: <reason>`. A
// returned error means the check could not run (a key could not be built).
func Run(ctx context.Context, out io.Writer, client *kadwire.Client) (*Result, error) {
	c := &checker{client: client, out: out, result: Result{Passed: map[string]bool{}}}
	c.checkRawKey(ctx)
	c.checkCustomNamespace(ctx)
	if err := c.checkPublicKey(ctx); err != nil {
		return nil, err
	}
	if err := c.checkIPNS(ctx); err != nil {
		return nil, err
	}
	return &c.result, nil
}

func (c *checker) record(name string, passed bool, reason string) {
	c.result.Names = append(c.result.Names, name)
	c.result.Passed[name] = passed
	if passed {
		fmt.Fprintf(c.out, "PUT-CHECK PASS %s\n", name)
		return
	}
	fmt.Fprintf(c.out, "PUT-CHECK FAIL %s: %s\n", name, reason)
}

// put sends PUT_VALUE and reports whether the server stored the record (it echoes
// it) or refused it (it closes or resets the stream). Any other error is returned.
func (c *checker) put(ctx context.Context, key string, value []byte) (stored bool, err error) {
	record := &recpb.Record{Key: []byte(key), Value: value}
	request := pb.NewMessage(pb.Message_PUT_VALUE, record.Key, 0)
	request.Record = record
	exchangeCtx, cancel := context.WithTimeout(ctx, kadwire.Timeout)
	defer cancel()
	reply, err := c.client.Exchange(exchangeCtx, request)
	if err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, network.ErrReset) {
			return false, nil
		}
		return false, err
	}
	return string(reply.GetRecord().GetValue()) == string(value), nil
}

// read asks the server for key with GET_VALUE; nil when it holds no value.
func (c *checker) read(ctx context.Context, key string) ([]byte, error) {
	exchangeCtx, cancel := context.WithTimeout(ctx, kadwire.Timeout)
	defer cancel()
	reply, err := c.client.Exchange(exchangeCtx, pb.NewMessage(pb.Message_GET_VALUE, []byte(key), 0))
	if err != nil {
		return nil, err
	}
	return reply.GetRecord().GetValue(), nil
}

// expectPut records a case: the put of value under key is stored (wantStored) or refused.
func (c *checker) expectPut(ctx context.Context, name, key string, value []byte, wantStored bool) {
	stored, err := c.put(ctx, key, value)
	switch {
	case err != nil:
		c.record(name, false, fmt.Sprintf("the exchange is neither a store nor a refusal: %v", err))
	case stored != wantStored:
		c.record(name, false, fmt.Sprintf("stored=%t, want %t", stored, wantStored))
	default:
		c.record(name, true, "")
	}
}

// expectRead records a case: reading key back returns value (nil: nothing is stored).
func (c *checker) expectRead(ctx context.Context, name, key string, value []byte) {
	got, err := c.read(ctx, key)
	switch {
	case err != nil:
		c.record(name, false, fmt.Sprintf("GET_VALUE failed: %v", err))
	case string(got) != string(value):
		c.record(name, false, fmt.Sprintf("read %d bytes, want %d", len(got), len(value)))
	default:
		c.record(name, true, "")
	}
}

// checkRawKey: a 32-byte key, the first rendezvous design, is refused (ADR 0010 S8-2).
func (c *checker) checkRawKey(ctx context.Context) {
	digest := sha256.Sum256([]byte("pigeon.e2e.put-check.raw-key"))
	key := string(digest[:])
	c.expectPut(ctx, "raw-key-refused", key, []byte("sealed record"), false)
	c.expectRead(ctx, "raw-key-not-stored", key, nil)
}

// checkCustomNamespace: a namespaced custom key is refused too (ADR 0010 S8-2).
func (c *checker) checkCustomNamespace(ctx context.Context) {
	key := "/pigeon/put-check"
	c.expectPut(ctx, "custom-namespace-refused", key, []byte("sealed record"), false)
	c.expectRead(ctx, "custom-namespace-not-stored", key, nil)
}

// checkPublicKey: the accepted twin of the refusals, a /pk record of a public key.
func (c *checker) checkPublicKey(ctx context.Context) error {
	_, public, err := crypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		return fmt.Errorf("generate key: %w", err)
	}
	id, err := peer.IDFromPublicKey(public)
	if err != nil {
		return fmt.Errorf("peer id: %w", err)
	}
	value, err := crypto.MarshalPublicKey(public)
	if err != nil {
		return fmt.Errorf("marshal public key: %w", err)
	}
	key := "/pk/" + string(id)
	c.expectPut(ctx, "pk-accepted", key, value, true)
	c.expectRead(ctx, "pk-read-back", key, value)
	return nil
}

// checkIPNS: a signed IPNS record of exactly 10 240 bytes is stored and read back, the same
// construction at 10 241 bytes is refused (ADR 0010 S8-5). Each record has its own name, so a
// refusal cannot be an old-sequence refusal.
func (c *checker) checkIPNS(ctx context.Context) error {
	atLimitKey, atLimit, err := ipnsRecord(IPNSLimit)
	if err != nil {
		return err
	}
	c.expectPut(ctx, "ipns-10240-accepted", atLimitKey, atLimit, true)
	c.expectRead(ctx, "ipns-10240-read-back", atLimitKey, atLimit)

	overLimitKey, overLimit, err := ipnsRecord(IPNSLimit + 1)
	if err != nil {
		return err
	}
	c.expectPut(ctx, "ipns-10241-refused", overLimitKey, overLimit, false)
	c.expectRead(ctx, "ipns-10241-not-stored", overLimitKey, nil)
	return nil
}

// ipnsRecord returns the DHT key and the serialization of a V2-signed IPNS record, of a fresh
// name, that is exactly size bytes long. One metadata entry of the signed data pads it.
func ipnsRecord(size int) (key string, serialized []byte, err error) {
	private, public, err := crypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		return "", nil, fmt.Errorf("generate key: %w", err)
	}
	id, err := peer.IDFromPublicKey(public)
	if err != nil {
		return "", nil, fmt.Errorf("peer id: %w", err)
	}
	target, err := path.NewPath("/ipfs/bafkreigh2akiscaildcqabsyg3dfr6chu3fgpregiymsck7e7aqa4s52zy")
	if err != nil {
		return "", nil, fmt.Errorf("record target: %w", err)
	}
	build := func(padding int) ([]byte, error) {
		record, err := ipns.NewRecord(private, target, 1, time.Now().Add(time.Hour), time.Minute,
			ipns.WithMetadata(map[string]any{"padding": string(make([]byte, padding))}))
		if err != nil {
			return nil, fmt.Errorf("new record: %w", err)
		}
		return ipns.MarshalRecord(record)
	}
	padding := 1000
	for range 8 {
		raw, err := build(padding)
		if err != nil {
			return "", nil, err
		}
		if len(raw) == size {
			return string(ipns.NameFromPeer(id).RoutingKey()), raw, nil
		}
		padding += size - len(raw)
	}
	return "", nil, fmt.Errorf("cannot pad an IPNS record to %d bytes", size)
}
