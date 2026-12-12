// SPDX-License-Identifier: AGPL-3.0-only

// Command kad-dht is the e2e stand-in for a public Amino server: a Kademlia
// server of go-libp2p-kad-dht in server mode with the default protocol prefix
// and the default validator, which accepts a PUT_VALUE only under /pk and
// /ipns (ADR 0010 S8-2) and an IPNS record of at most 10 240 bytes (S8-5).
//
//	kad-dht          serve on TCP port 4001 (the default)
//	kad-dht health   exit 0 only when that server answers a Kademlia PING
//
// The server dials nobody (no bootstrap peers) and keeps its records in memory.
package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/libp2p/go-libp2p"
	dht "github.com/libp2p/go-libp2p-kad-dht"
	"github.com/libp2p/go-libp2p-kad-dht/amino"
	pb "github.com/libp2p/go-libp2p-kad-dht/pb"

	"pigeon-e2e-kad-dht/kadwire"
	"pigeon-e2e-kad-dht/testid"
)

func main() {
	command := "serve"
	if len(os.Args) > 1 {
		command = os.Args[1]
	}
	var err error
	switch {
	case len(os.Args) > 2:
		err = fmt.Errorf("usage: kad-dht [serve|health]")
	case command == "serve":
		err = serve()
	case command == "health":
		err = health()
	default:
		err = fmt.Errorf("usage: kad-dht [serve|health]")
	}
	if err != nil {
		log.Fatalf("kad-dht %s: %v", command, err)
	}
}

func serve() error {
	key, err := testid.PrivateKey()
	if err != nil {
		return err
	}
	host, err := libp2p.New(
		libp2p.Identity(key),
		libp2p.ListenAddrStrings(fmt.Sprintf("/ip4/0.0.0.0/tcp/%d", testid.ListenPort)),
		libp2p.DisableRelay(),
	)
	if err != nil {
		return fmt.Errorf("host: %w", err)
	}
	defer func() { _ = host.Close() }()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	server, err := dht.New(host, dht.Mode(dht.ModeServer))
	if err != nil {
		return fmt.Errorf("dht: %w", err)
	}
	defer func() { _ = server.Close() }()

	log.Printf("kad-dht: server mode, peer id %s, listening on %v", host.ID(), host.Addrs())
	<-ctx.Done()
	log.Printf("kad-dht: stopping")
	return nil
}

func health() error {
	id, err := testid.PeerID()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), kadwire.Timeout)
	defer cancel()
	client, err := kadwire.Dial(ctx, fmt.Sprintf("/ip4/127.0.0.1/tcp/%d/p2p/%s", testid.ListenPort, id), amino.ProtocolID)
	if err != nil {
		return fmt.Errorf("unhealthy: %w", err)
	}
	defer func() { _ = client.Close() }()
	reply, err := client.Exchange(ctx, pb.NewMessage(pb.Message_PING, nil, 0))
	if err != nil {
		return fmt.Errorf("unhealthy: %w", err)
	}
	if reply.GetType() != pb.Message_PING {
		return fmt.Errorf("unhealthy: reply to PING is %s", reply.GetType())
	}
	return nil
}
