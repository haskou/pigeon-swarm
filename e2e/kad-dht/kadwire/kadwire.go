// SPDX-License-Identifier: AGPL-3.0-only

// Package kadwire is a minimal Kademlia client over one libp2p stream per
// request: it sends one request message and reads one response, so a caller
// can see exactly what a server accepts or refuses (the DHT client of
// go-libp2p-kad-dht validates a record on its own side first and would never
// send the record that the server must refuse).
package kadwire

import (
	"bufio"
	"context"
	"fmt"
	"time"

	"github.com/libp2p/go-libp2p"
	pb "github.com/libp2p/go-libp2p-kad-dht/pb"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/libp2p/go-msgio"
	"github.com/libp2p/go-msgio/pbio"
	ma "github.com/multiformats/go-multiaddr"
	"google.golang.org/protobuf/proto"
)

// Client is a libp2p host that listens nowhere and talks to one server.
type Client struct {
	host     host.Host
	server   peer.ID
	protocol protocol.ID
}

// Dial connects to the server at address, a multiaddr that ends in /p2p/<id>, and
// speaks the Kademlia protocol to it. The handshake authenticates that PeerId.
func Dial(ctx context.Context, address string, kademlia protocol.ID) (*Client, error) {
	maddr, err := ma.NewMultiaddr(address)
	if err != nil {
		return nil, fmt.Errorf("address %q: %w", address, err)
	}
	info, err := peer.AddrInfoFromP2pAddr(maddr)
	if err != nil {
		return nil, fmt.Errorf("address %q: %w", address, err)
	}
	h, err := libp2p.New(libp2p.NoListenAddrs, libp2p.DisableRelay())
	if err != nil {
		return nil, fmt.Errorf("client host: %w", err)
	}
	if err := h.Connect(ctx, *info); err != nil {
		_ = h.Close()
		return nil, fmt.Errorf("connect %s: %w", address, err)
	}
	return &Client{host: h, server: info.ID, protocol: kademlia}, nil
}

// Close closes the client host.
func (c *Client) Close() error { return c.host.Close() }

// Exchange sends one request on a fresh Kademlia stream and returns the
// response. A server that refuses a request closes or resets the stream, which
// is the returned error.
func (c *Client) Exchange(ctx context.Context, request *pb.Message) (*pb.Message, error) {
	stream, err := c.host.NewStream(ctx, c.server, c.protocol)
	if err != nil {
		return nil, fmt.Errorf("open %s stream: %w", c.protocol, err)
	}
	defer func() { _ = stream.Reset() }()
	if deadline, ok := ctx.Deadline(); ok {
		if err := stream.SetDeadline(deadline); err != nil {
			return nil, fmt.Errorf("stream deadline: %w", err)
		}
	}
	writer := bufio.NewWriter(stream)
	if err := pbio.NewDelimitedWriter(writer).WriteMsg(request); err != nil {
		return nil, fmt.Errorf("write request: %w", err)
	}
	if err := writer.Flush(); err != nil {
		return nil, fmt.Errorf("write request: %w", err)
	}
	reader := msgio.NewVarintReaderSize(stream, network.MessageSizeMax)
	raw, err := reader.ReadMsg()
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}
	defer reader.ReleaseMsg(raw)
	response := new(pb.Message)
	if err := proto.Unmarshal(raw, response); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return response, nil
}

// Timeout is how long one exchange may take.
const Timeout = 5 * time.Second
