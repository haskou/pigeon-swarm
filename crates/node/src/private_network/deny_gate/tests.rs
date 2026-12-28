// SPDX-License-Identifier: AGPL-3.0-only
//! The verdict in each direction, and the count of the denials. The forms of
//! address are the tests of `tcp_address`; here one bad form stands for all.

use super::*;

const PEER: &str = "12D3KooWD3eckifWpRn9wQpMG9R9hX3sD158z7EqHWmweQAJU5SA";
const OTHER: &str = "12D3KooWRwiPkkrH7V9ycCazhdbHNfuDiXaEHaSvCDnoKoyPRX6h";
const LOCAL: &str = "/ip4/192.0.2.9/tcp/4001";
const REMOTE: &str = "/ip4/192.0.2.1/tcp/50000";
const QUIC: &str = "/ip4/192.0.2.1/udp/4001/quic-v1";

const NOT_TCP: Denial = Denial::Address(AddressRefusal::NotPlainTcp);
const WRONG_PEER: Denial = Denial::Address(AddressRefusal::UnexpectedPeer);

fn id() -> ConnectionId {
    ConnectionId::new_unchecked(1)
}

fn peer() -> PeerId {
    PEER.parse().unwrap()
}

fn address(text: &str) -> Multiaddr {
    text.parse().unwrap()
}

/// The reason of a denial, or nothing when the gate let the connection pass.
fn reason<T>(result: Result<T, ConnectionDenied>) -> Option<Denial> {
    result
        .err()
        .map(|denied| denied.downcast::<Denial>().unwrap())
}

fn pending_inbound(gate: &mut DenyGate, local: &str, remote: &str) -> Option<Denial> {
    reason(gate.handle_pending_inbound_connection(id(), &address(local), &address(remote)))
}

fn established_inbound(gate: &mut DenyGate, local: &str, remote: &str) -> Option<Denial> {
    reason(gate.handle_established_inbound_connection(
        id(),
        peer(),
        &address(local),
        &address(remote),
    ))
}

fn dial(gate: &mut DenyGate, expected: Option<PeerId>, addresses: &[&str]) -> Option<Denial> {
    let addresses: Vec<_> = addresses.iter().map(|text| address(text)).collect();
    reason(gate.handle_pending_outbound_connection(id(), expected, &addresses, Endpoint::Dialer))
}

#[test]
fn an_inbound_tcp_connection_passes_both_steps() {
    let mut gate = DenyGate::new();
    assert_eq!(pending_inbound(&mut gate, LOCAL, REMOTE), None);
    assert_eq!(established_inbound(&mut gate, LOCAL, REMOTE), None);
    assert_eq!(gate.denials(), 0);
}

#[test]
fn an_inbound_connection_from_another_transport_is_denied_at_both_steps() {
    let mut gate = DenyGate::new();
    assert_eq!(pending_inbound(&mut gate, LOCAL, QUIC), Some(NOT_TCP));
    assert_eq!(established_inbound(&mut gate, LOCAL, QUIC), Some(NOT_TCP));
}

#[test]
fn an_inbound_connection_accepted_on_another_transport_is_denied_at_both_steps() {
    let mut gate = DenyGate::new();
    assert_eq!(pending_inbound(&mut gate, QUIC, REMOTE), Some(NOT_TCP));
    assert_eq!(established_inbound(&mut gate, QUIC, REMOTE), Some(NOT_TCP));
}

#[test]
fn an_inbound_address_that_names_a_peer_is_denied_before_the_handshake() {
    let mut gate = DenyGate::new();
    let named = format!("{REMOTE}/p2p/{PEER}");
    assert_eq!(pending_inbound(&mut gate, LOCAL, &named), Some(WRONG_PEER));
}

#[test]
fn an_inbound_address_may_name_only_the_proved_peer_after_the_handshake() {
    let mut gate = DenyGate::new();
    let named = format!("{REMOTE}/p2p/{PEER}");
    assert_eq!(established_inbound(&mut gate, LOCAL, &named), None);
    let other = format!("{REMOTE}/p2p/{OTHER}");
    assert_eq!(
        established_inbound(&mut gate, LOCAL, &other),
        Some(WRONG_PEER)
    );
}

#[test]
fn a_dial_of_a_known_peer_over_tcp_passes_and_gets_no_address_from_the_gate() {
    let mut gate = DenyGate::new();
    let added = gate
        .handle_pending_outbound_connection(
            id(),
            Some(peer()),
            &[
                address(REMOTE),
                address(&format!("/ip6/::1/tcp/4001/p2p/{PEER}")),
            ],
            Endpoint::Dialer,
        )
        .unwrap();
    assert_eq!(added, Vec::<Multiaddr>::new());
    assert_eq!(gate.denials(), 0);
}

#[test]
fn a_dial_without_an_expected_peer_is_denied() {
    let mut gate = DenyGate::new();
    assert_eq!(
        dial(&mut gate, None, &[REMOTE]),
        Some(Denial::NoExpectedPeer)
    );
}

#[test]
fn a_dial_with_an_empty_address_list_is_denied() {
    let mut gate = DenyGate::new();
    assert_eq!(dial(&mut gate, Some(peer()), &[]), Some(Denial::NoAddress));
}

#[test]
fn one_bad_address_denies_the_whole_dial_wherever_it_stands() {
    let mut gate = DenyGate::new();
    for addresses in [
        [QUIC, REMOTE, LOCAL],
        [REMOTE, QUIC, LOCAL],
        [REMOTE, LOCAL, QUIC],
    ] {
        assert_eq!(dial(&mut gate, Some(peer()), &addresses), Some(NOT_TCP));
    }
}

#[test]
fn a_dial_address_that_names_another_peer_is_denied() {
    let mut gate = DenyGate::new();
    let other = format!("{REMOTE}/p2p/{OTHER}");
    assert_eq!(dial(&mut gate, Some(peer()), &[&other]), Some(WRONG_PEER));
}

#[test]
fn an_outbound_connection_gets_the_same_verdict_for_every_role_and_port_use() {
    for role in [Endpoint::Dialer, Endpoint::Listener] {
        for port_use in [PortUse::New, PortUse::Reuse] {
            let mut gate = DenyGate::new();
            let mut established = |text: &str| {
                reason(gate.handle_established_outbound_connection(
                    id(),
                    peer(),
                    &address(text),
                    role,
                    port_use,
                ))
            };
            assert_eq!(established(REMOTE), None);
            assert_eq!(established(&format!("{REMOTE}/p2p/{PEER}")), None);
            assert_eq!(established(QUIC), Some(NOT_TCP));
            assert_eq!(
                established(&format!("{REMOTE}/p2p/{OTHER}")),
                Some(WRONG_PEER)
            );
            assert_eq!(gate.denials(), 2, "{role:?} {port_use:?}");
        }
    }
}

#[test]
fn a_pending_dial_gets_the_same_verdict_for_every_role() {
    for role in [Endpoint::Dialer, Endpoint::Listener] {
        let mut gate = DenyGate::new();
        let mut pending = |text: &str| {
            reason(gate.handle_pending_outbound_connection(
                id(),
                Some(peer()),
                &[address(text)],
                role,
            ))
        };
        assert_eq!(pending(REMOTE), None, "{role:?}");
        assert_eq!(pending(QUIC), Some(NOT_TCP), "{role:?}");
    }
}

#[test]
fn every_denied_attempt_counts_once_and_an_admitted_one_never() {
    let mut gate = DenyGate::new();
    pending_inbound(&mut gate, LOCAL, QUIC);
    assert_eq!(gate.denials(), 1);
    established_inbound(&mut gate, LOCAL, QUIC);
    assert_eq!(gate.denials(), 2);
    // Two bad addresses in one dial are one denied attempt.
    dial(&mut gate, Some(peer()), &[QUIC, QUIC]);
    assert_eq!(gate.denials(), 3);
    dial(&mut gate, Some(peer()), &[REMOTE]);
    assert_eq!(gate.denials(), 3);
}

#[test]
fn the_count_of_denials_stays_at_its_largest_value() {
    let mut gate = DenyGate {
        denials: u64::MAX - 1,
    };
    pending_inbound(&mut gate, LOCAL, QUIC);
    assert_eq!(gate.denials(), u64::MAX);
    assert_eq!(pending_inbound(&mut gate, LOCAL, QUIC), Some(NOT_TCP));
    assert_eq!(gate.denials(), u64::MAX);
}

#[test]
fn a_denial_names_its_cause_once() {
    let denial = Denial::Address(AddressRefusal::Relayed);
    assert_eq!(
        denial.to_string(),
        "the connection does not run over plain TCP to its peer"
    );
    let source = std::error::Error::source(&denial).unwrap();
    assert_eq!(source.to_string(), "the address goes through a relay");
}
