// SPDX-License-Identifier: AGPL-3.0-only

package putcheck

import (
	"context"
	"fmt"
	"io"
	"slices"

	"github.com/libp2p/go-libp2p"
	dht "github.com/libp2p/go-libp2p-kad-dht"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/protocol"

	"pigeon-e2e-kad-dht/kadwire"
)

// controlPrefix is the protocol prefix of the planted server. It is not the
// Amino prefix, because go-libp2p-kad-dht enforces the default validator only
// for that prefix and the control needs a validator that accepts everything.
const controlPrefix protocol.ID = "/pigeon-e2e-control"

// controlRefusals are the cases that a server which accepts everything must fail.
var controlRefusals = []string{
	"raw-key-refused", "raw-key-not-stored",
	"custom-namespace-refused", "custom-namespace-not-stored",
	"ipns-10241-refused", "ipns-10241-not-stored",
}

// acceptAll validates every key and value: the planted bug of the control.
type acceptAll struct{}

func (acceptAll) Validate(string, []byte) error        { return nil }
func (acceptAll) Select(string, [][]byte) (int, error) { return 0, nil }

// Control proves that the cases fire: it starts a server that accepts every key
// and every size, runs the cases against it and requires exactly the refusal
// cases to fail (the accepted twins must still pass, so the failures are not a
// broken transport). It prints the cases and a `PUT-CHECK CONTROL` line.
func Control(ctx context.Context, out io.Writer) error {
	server, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"), libp2p.DisableRelay())
	if err != nil {
		return fmt.Errorf("control server host: %w", err)
	}
	defer func() { _ = server.Close() }()
	permissive, err := dht.New(server, dht.Mode(dht.ModeServer), dht.ProtocolPrefix(controlPrefix), dht.Validator(acceptAll{}))
	if err != nil {
		return fmt.Errorf("control server: %w", err)
	}
	defer func() { _ = permissive.Close() }()

	client, err := kadwire.Dial(ctx, address(server), controlPrefix+"/kad/1.0.0")
	if err != nil {
		return err
	}
	defer func() { _ = client.Close() }()
	result, err := Run(ctx, out, client)
	if err != nil {
		return err
	}
	failed := result.Failed()
	slices.Sort(failed)
	want := slices.Clone(controlRefusals)
	slices.Sort(want)
	if !slices.Equal(failed, want) {
		return fmt.Errorf("CONTROL FAILED: the permissive server failed %v, want exactly %v", failed, want)
	}
	fmt.Fprintf(out, "PUT-CHECK CONTROL ok: a server that accepts everything fails the %d refusal cases and passes the others\n", len(want))
	return nil
}

func address(server host.Host) string {
	return fmt.Sprintf("%s/p2p/%s", server.Addrs()[0], server.ID())
}
