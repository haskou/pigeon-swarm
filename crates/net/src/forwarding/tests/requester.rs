// SPDX-License-Identifier: AGPL-3.0-only
//! What a requester keeps: which targets need a forwarder, which forwarders a
//! target names, and how many paths are open.

use std::time::Duration;

use libp2p::{Multiaddr, PeerId};
use tokio::time::Instant;

use super::{
    super::{OwnPaths, PathNetwork, Unreachable, forwarders_named},
    checked, peer,
};
use crate::dial_filter::DialPolicy;

const TARGET: u8 = 4;
const OWN: u8 = 3;

/// A circuit address of the target at the relay `relay`.
fn circuit(relay_address: &str, relay: u8) -> Multiaddr {
    let (relay, target) = (peer(relay), peer(TARGET));
    format!("{relay_address}/p2p/{relay}/p2p-circuit/p2p/{target}")
        .parse()
        .expect("an address")
}

/// The dial addresses for `addresses`, as text without the forwarder.
fn named(network: PathNetwork, addresses: &[Multiaddr]) -> Vec<String> {
    let limits = checked(network, |_| {}).expect("the defaults");
    let (target, own) = (peer(TARGET), peer(OWN));
    forwarders_named(addresses, &target, &own, DialPolicy::Public, &limits)
        .iter()
        .map(ToString::to_string)
        .collect()
}

fn dial(address: &str, relay: u8) -> String {
    format!("{address}/p2p/{}", peer(relay))
}

const FIRST: &str = "/ip4/203.0.114.7/tcp/4001";
const SECOND: &str = "/ip4/198.41.0.4/tcp/4001";
const THIRD: &str = "/ip6/2a00:1450::7/tcp/4001";
const FOURTH: &str = "/ip4/9.9.9.9/udp/4001/quic-v1";

#[test]
fn the_first_three_relays_of_the_circuit_addresses_are_the_forwarders() {
    let addresses = [
        circuit(FIRST, 10),
        circuit(SECOND, 11),
        circuit(THIRD, 12),
        circuit(FOURTH, 13),
    ];
    let expected = [dial(FIRST, 10), dial(SECOND, 11), dial(THIRD, 12)];
    assert_eq!(named(PathNetwork::Public, &addresses), expected);
    let turned: Vec<_> = addresses.iter().rev().cloned().collect();
    let expected = [dial(FOURTH, 13), dial(THIRD, 12), dial(SECOND, 11)];
    assert_eq!(named(PathNetwork::Public, &turned), expected);
}

#[test]
fn an_address_that_names_no_other_node_for_this_target_is_left_out() {
    let of_another: Multiaddr = format!(
        "{SECOND}/p2p/{}/p2p-circuit/p2p/{}",
        peer(11),
        PeerId::random()
    )
    .parse()
    .expect("an address");
    let addresses = [
        SECOND.parse().expect("an address"),
        of_another,
        circuit(SECOND, OWN),
        circuit(SECOND, TARGET),
        "/p2p-circuit".parse().expect("an address"),
        circuit(FIRST, 10),
        circuit(SECOND, 10),
    ];
    let expected = [dial(FIRST, 10)];
    assert_eq!(named(PathNetwork::Public, &addresses), expected);
}

#[test]
fn an_address_that_a_public_node_does_not_dial_is_left_out() {
    let refused = [
        "/ip4/127.0.0.1/tcp/4001",
        "/ip4/10.0.0.7/tcp/4001",
        "/ip4/169.254.0.7/tcp/4001",
        "/ip6/fe80::7/tcp/4001",
        "/dns4/example.org/tcp/4001",
    ];
    let mut addresses: Vec<_> = (20..)
        .zip(refused)
        .map(|(relay, address)| circuit(address, relay))
        .collect();
    addresses.push(circuit(FIRST, 10));
    let expected = [dial(FIRST, 10)];
    assert_eq!(named(PathNetwork::Public, &addresses), expected);
}

#[test]
fn a_second_forwarder_of_one_address_group_is_left_out() {
    let addresses = [
        circuit(FIRST, 10),
        circuit("/ip4/203.0.200.1/tcp/4001", 11),
        circuit("/ip4/203.1.114.7/tcp/4001", 12),
        circuit(THIRD, 13),
        circuit("/ip6/2a00:1450:ffff::1/tcp/4001", 14),
    ];
    let expected = [
        dial(FIRST, 10),
        dial("/ip4/203.1.114.7/tcp/4001", 12),
        dial(THIRD, 13),
    ];
    assert_eq!(named(PathNetwork::Public, &addresses), expected);
}

const MINUTE: Duration = Duration::from_secs(60);

#[tokio::test(start_paused = true)]
async fn a_target_that_was_not_reached_needs_a_forwarder_for_ten_minutes() {
    let start = Instant::now();
    let mut kept = Unreachable::new(10 * MINUTE);
    assert!(!kept.holds(&peer(TARGET), start));

    kept.failed(peer(TARGET), start);

    let last = start + 10 * MINUTE - Duration::from_millis(1);
    let held = [start, last, start + 10 * MINUTE].map(|now| kept.holds(&peer(TARGET), now));
    assert_eq!(held, [true, true, false]);
    assert!(!kept.holds(&peer(OWN), start), "another target");
}

#[tokio::test(start_paused = true)]
async fn a_direct_connection_clears_the_result_at_once() {
    let now = Instant::now();
    let mut kept = Unreachable::new(10 * MINUTE);
    kept.failed(peer(TARGET), now);
    kept.failed(peer(OWN), now);
    kept.connected(&peer(TARGET));
    let held = [TARGET, OWN].map(|seed| kept.holds(&peer(seed), now));
    assert_eq!(held, [false, true]);
}

#[tokio::test(start_paused = true)]
async fn at_most_256_results_are_kept_and_the_oldest_leaves() {
    let start = Instant::now();
    let mut kept = Unreachable::new(10 * MINUTE);
    let targets: Vec<PeerId> = (0..=u8::MAX).map(peer).collect();
    let at = |place: u32| start + Duration::from_millis(1) * place;
    for (place, target) in (0..).zip(&targets) {
        kept.failed(*target, at(place));
    }
    let now = at(300);
    let held = |kept: &Unreachable| {
        let held = targets.iter().map(|target| kept.holds(target, now));
        held.collect::<Vec<bool>>()
    };
    assert_eq!(held(&kept), [true; 256]);

    // The first one failed again, so the second one is the oldest now.
    kept.failed(targets[0], at(299));
    kept.failed(PeerId::random(), now);

    let mut expected = [true; 256];
    expected[1] = false;
    assert_eq!(held(&kept), expected);
}

#[test]
fn a_node_has_12_own_paths_2_to_a_target_and_one_through_a_forwarder() {
    let own = OwnPaths::default();
    let first = own.take(peer(TARGET), peer(10));
    assert!(first.is_some());
    assert!(own.take(peer(TARGET), peer(10)).is_none(), "one forwarder");
    let _second = own.clone().take(peer(TARGET), peer(11)).expect("a place");
    assert!(
        own.take(peer(TARGET), peer(12)).is_none(),
        "two to a target"
    );

    // Ten more to five other targets, through the same two forwarders.
    let others: Vec<_> = (20..25)
        .flat_map(|target| [10, 11].map(|forwarder| own.take(peer(target), peer(forwarder))))
        .collect();
    assert!(others.iter().all(Option::is_some));
    assert!(own.take(peer(30), peer(10)).is_none(), "twelve in all");

    drop(first);
    assert!(own.take(peer(30), peer(10)).is_some(), "a place came back");
}
