// SPDX-License-Identifier: AGPL-3.0-only

// Command pq-peer is a go-libp2p peer that offers TLS as its only secure channel
// and TCP or QUIC as its only transport. It shows from outside which key exchange
// a node accepts (ADR 0012 sections 2.1 and 7):
//
//	pq-peer dial <tcp|quic> <node multiaddr ending in /p2p/<id>>
//	pq-peer listen <tcp|quic>
//
// The key exchange groups are the defaults of Go. The caller takes the hybrid
// group away with GODEBUG=tlsmlkem=0 and the program never does, so a run with
// and a run without the group are the same program with the same key.
//
// `dial` prints one line, `CONNECTED <transport> <peer id>` (exit 0) or
// `FAILED <error on one line>` (exit 1). `listen` prints `LISTENING <port>`,
// then a CONNECTED line for each connection, until it is told to stop.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	libp2ptls "github.com/libp2p/go-libp2p/p2p/security/tls"
	libp2pquic "github.com/libp2p/go-libp2p/p2p/transport/quic"
	"github.com/libp2p/go-libp2p/p2p/transport/tcp"
	"github.com/multiformats/go-multiaddr"

	"pigeon-e2e-kad-dht/testid"
)

const usage = "usage: pq-peer dial <tcp|quic> <node multiaddr ending in /p2p/<id>> | pq-peer listen <tcp|quic>"

// listenPort differs from testid.ListenPort: the peer shares the network of the
// Kademlia server, which holds that one.
const listenPort = 4002

// dialTimeout is far above a handshake on a local network, so a dial that ends by
// it was not refused.
const dialTimeout = 30 * time.Second

var errUsage = errors.New(usage)

func main() {
	connected, err := run(os.Args[1:])
	switch {
	case err != nil:
		fmt.Fprintf(os.Stderr, "pq-peer: %v\n", err)
		os.Exit(2)
	case !connected:
		os.Exit(1)
	}
}

// run reports whether the peer did what it was asked; an error is a setup problem.
func run(args []string) (connected bool, err error) {
	switch {
	case len(args) == 3 && args[0] == "dial":
		return dial(args[1], args[2])
	case len(args) == 2 && args[0] == "listen":
		return true, listen(args[1])
	default:
		return false, errUsage
	}
}

// options returns the options of a peer with one transport, TLS alone and the fixed
// identity of the module, and the address it listens on over that transport.
func options(transport string) (common []libp2p.Option, listenAddress string, err error) {
	key, err := testid.PrivateKey()
	if err != nil {
		return nil, "", err
	}
	common = []libp2p.Option{
		libp2p.Identity(key),
		libp2p.Security(libp2ptls.ID, libp2ptls.New),
		libp2p.DisableRelay(),
	}
	switch transport {
	case "tcp":
		return append(common, libp2p.Transport(tcp.NewTCPTransport)),
			fmt.Sprintf("/ip4/0.0.0.0/tcp/%d", listenPort), nil
	case "quic":
		return append(common, libp2p.Transport(libp2pquic.NewTransport)),
			fmt.Sprintf("/ip4/0.0.0.0/udp/%d/quic-v1", listenPort), nil
	default:
		return nil, "", errUsage
	}
}

func dial(transport, address string) (connected bool, err error) {
	node, err := peer.AddrInfoFromString(address)
	if err != nil {
		return false, fmt.Errorf("address %q: %w", address, err)
	}
	common, _, err := options(transport)
	if err != nil {
		return false, err
	}
	host, err := libp2p.New(append(common, libp2p.NoListenAddrs)...)
	if err != nil {
		return false, fmt.Errorf("host: %w", err)
	}
	defer func() { _ = host.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), dialTimeout)
	defer cancel()
	if err := host.Connect(ctx, *node); err != nil {
		fmt.Printf("FAILED %s\n", strings.Join(strings.Fields(err.Error()), " "))
		return false, nil
	}
	for _, conn := range host.Network().ConnsToPeer(node.ID) {
		printConnected(conn)
		return true, nil
	}
	fmt.Println("FAILED the connection closed after the handshake")
	return false, nil
}

func listen(transport string) error {
	common, listenAddress, err := options(transport)
	if err != nil {
		return err
	}
	// Without an address first: the notifiee is there before a peer can connect.
	host, err := libp2p.New(append(common, libp2p.NoListenAddrs)...)
	if err != nil {
		return fmt.Errorf("host: %w", err)
	}
	defer func() { _ = host.Close() }()
	host.Network().Notify(&network.NotifyBundle{
		ConnectedF: func(_ network.Network, conn network.Conn) { printConnected(conn) },
	})
	address, err := multiaddr.NewMultiaddr(listenAddress)
	if err != nil {
		return fmt.Errorf("address %q: %w", listenAddress, err)
	}
	if err := host.Network().Listen(address); err != nil {
		return fmt.Errorf("listen on %s: %w", address, err)
	}
	fmt.Printf("LISTENING %d\n", listenPort)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	<-ctx.Done()
	return nil
}

// printConnected writes the line of one connection, whose handshake authenticated
// the peer id.
func printConnected(conn network.Conn) {
	fmt.Printf("CONNECTED %s %s\n", conn.ConnState().Transport, conn.RemotePeer())
}
