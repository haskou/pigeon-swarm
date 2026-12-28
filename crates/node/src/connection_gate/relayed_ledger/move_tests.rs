// SPDX-License-Identifier: AGPL-3.0-only
//! Tests of a reservation that moves to another connection to the same relay.

use libp2p::multiaddr::Protocol;

use super::*;

/// The relay library confirms the address of the new reservation, and tells the end of the
/// old one when its connection is gone.
#[test]
fn a_reservation_on_a_new_connection_outlives_the_end_of_the_old_one() {
    let relay = PeerId::random();
    let local = "/ip4/203.0.114.7/tcp/4001"
        .parse::<Multiaddr>()
        .unwrap()
        .with(Protocol::P2p(relay))
        .with(Protocol::P2pCircuit);
    let mut ledger = RelayedLedger::default();
    let comes_in = |ledger: &mut RelayedLedger, connection| {
        let connection = ConnectionId::new_unchecked(connection);
        let admitted = ledger.admit_incoming(connection, &local, Instant::now());
        ledger.forget(connection);
        admitted
    };
    ledger.reserved_at(relay);
    ledger.reserved_at(relay);

    ledger.lost(relay);
    assert_eq!(comes_in(&mut ledger, 1), Ok(()));

    ledger.lost(relay);
    assert_eq!(comes_in(&mut ledger, 2), Err(Refusal::UnknownRelay));

    // An end without a start counts for nothing later.
    ledger.lost(relay);
    ledger.reserved_at(relay);
    assert_eq!(comes_in(&mut ledger, 3), Ok(()));
}
