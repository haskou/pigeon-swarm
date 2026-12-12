// SPDX-License-Identifier: AGPL-3.0-only

// Command put-check proves that the e2e Kademlia server validates what it stores
// like an Amino server (ADR 0010 S8-2, S8-5):
//
//	put-check <multiaddr of the server, ending in /p2p/<id>>
//	put-check --control
//
// The first form runs the cases of putcheck against the server and
// prints `PUT-CHECK PASS <case>` or `PUT-CHECK FAIL <case>: <reason>` per case,
// then `PUT-CHECK DONE <number of cases>`; it exits 1 when a case failed. The
// second form is the negative control: it runs the same cases against a planted
// server that accepts everything and exits 0 only when they fail as they must.
package main

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/libp2p/go-libp2p-kad-dht/amino"

	"pigeon-e2e-kad-dht/kadwire"
	"pigeon-e2e-kad-dht/putcheck"
	"pigeon-e2e-kad-dht/testid"
)

const usage = "usage: put-check <server multiaddr ending in /p2p/<id>> | put-check --control"

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if os.Args[1] == "--control" {
		if err := putcheck.Control(ctx, os.Stdout); err != nil {
			fmt.Fprintf(os.Stderr, "put-check: %v\n", err)
			os.Exit(1)
		}
		return
	}
	failed, err := check(ctx, os.Args[1])
	if err != nil {
		fmt.Fprintf(os.Stderr, "put-check: %v\n", err)
		os.Exit(2)
	}
	if failed {
		os.Exit(1)
	}
}

// check runs the cases against the server at address and reports whether one failed.
func check(ctx context.Context, address string) (failed bool, err error) {
	want, err := testid.PeerID()
	if err != nil {
		return false, err
	}
	// The handshake authenticates the PeerId of the address: it must be the fixed
	// identity that the harness documents.
	if !strings.HasSuffix(address, "/p2p/"+want.String()) {
		return false, fmt.Errorf("the address %q does not end in /p2p/%s, the fixed identity", address, want)
	}
	client, err := kadwire.Dial(ctx, address, amino.ProtocolID)
	if err != nil {
		return false, err
	}
	defer func() { _ = client.Close() }()
	result, err := putcheck.Run(ctx, os.Stdout, client)
	if err != nil {
		return false, err
	}
	fmt.Printf("PUT-CHECK DONE %d\n", len(result.Names))
	return len(result.Failed()) > 0, nil
}
