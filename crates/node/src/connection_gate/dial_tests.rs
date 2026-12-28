// SPDX-License-Identifier: AGPL-3.0-only
//! Tests of the addresses that one dial may name when one of them is behind a relay.

use libp2p::multiaddr::Protocol;

use super::{
    test_support::{WIDE, gate_config},
    *,
};

/// What the gate says of a dial to `addresses` in `role`, and the relayed connections that
/// it holds afterwards.
fn asked(addresses: &[Multiaddr], role: Endpoint) -> (Result<(), Refusal>, usize) {
    let mut gate = ConnectionGate::from_config(gate_config(WIDE, []));
    let verdict = gate
        .handle_pending_outbound_connection(ConnectionId::new_unchecked(1), None, addresses, role)
        .map(|_| ())
        .map_err(|denied| denied.downcast::<Refusal>().unwrap());
    (verdict, gate.relayed().held())
}

/// The swarm tries every address of a dial, and the gate counts one circuit for it.
#[test]
fn a_dial_through_a_relay_names_that_one_address_and_no_other() {
    let direct: Multiaddr = "/ip4/203.0.114.7/tcp/4001".parse().unwrap();
    let circuit = || {
        direct
            .clone()
            .with(Protocol::P2p(PeerId::random()))
            .with(Protocol::P2pCircuit)
            .with(Protocol::P2p(PeerId::random()))
    };
    for (addresses, expected) in [
        (vec![direct.clone(), direct.clone()], (Ok(()), 0)),
        (vec![circuit()], (Ok(()), 1)),
        (
            vec![circuit(), circuit()],
            (Err(Refusal::RelayedBesideOthers), 0),
        ),
        (
            vec![direct.clone(), circuit()],
            (Err(Refusal::RelayedBesideOthers), 0),
        ),
    ] {
        assert_eq!(
            asked(&addresses, Endpoint::Dialer),
            expected,
            "{addresses:?}"
        );
    }
    for addresses in [vec![circuit()], vec![direct.clone(), circuit()]] {
        assert_eq!(
            asked(&addresses, Endpoint::Listener),
            (Err(Refusal::NoSourceAddress), 0),
            "a peer asked for it: {addresses:?}"
        );
    }
}
