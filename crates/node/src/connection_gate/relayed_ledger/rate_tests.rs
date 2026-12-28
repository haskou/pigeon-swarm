// SPDX-License-Identifier: AGPL-3.0-only
//! Tests of the memory that the rate of the relays takes.

use std::time::Duration;

use libp2p::multiaddr::Protocol;

use super::*;

#[test]
fn a_relay_is_remembered_until_its_allowance_is_full_again() {
    let mut ledger = RelayedLedger::default();
    let start = Instant::now();
    let mut comes_in = |relay: PeerId, after: u64| {
        let local = "/ip4/203.0.114.7/tcp/4001"
            .parse::<Multiaddr>()
            .unwrap()
            .with(Protocol::P2p(relay))
            .with(Protocol::P2pCircuit);
        let connection = ConnectionId::new_unchecked(1);
        ledger.reserved_at(relay);
        ledger
            .admit_incoming(connection, &local, start + Duration::from_secs(after))
            .unwrap();
        ledger.forget(connection);
        ledger.rates.len()
    };

    assert_eq!(comes_in(PeerId::random(), 0), 1);
    // One connection is given back in five seconds.
    assert_eq!(comes_in(PeerId::random(), 4), 2);
    assert_eq!(comes_in(PeerId::random(), 9), 1);
}
