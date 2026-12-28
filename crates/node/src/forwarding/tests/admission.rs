// SPDX-License-Identifier: AGPL-3.0-only
//! What a forwarder carries: who gets a place, on which connection the second hop
//! opens, and the answer to everybody else.

use std::{
    collections::HashSet,
    time::{Duration, Instant},
};

use libp2p::{Multiaddr, PeerId, swarm::ConnectionId};
use pigeon_net::forwarding::{ForwardingSettings, PathNetwork};
use pigeon_proto::member_forwarding::{
    HopCode::{self, Busy, ForwardingOff, Malformed, NotAllowed, TargetUnavailable},
    HopKind,
};

use super::{
    super::{ForwarderAdmission, Links, Place},
    connection, frame, ipv4, ipv6, limits, peer,
};
use crate::connection_gate::PrefixLengths;

const OWN: u16 = 1;
/// The targets with a link are the peers from here on.
const TARGETS: u16 = 100;
const GIB: u64 = 1 << 30;

/// A forwarder whose clock stands still until a test moves it, with a link to each
/// of six targets.
struct Forwarder {
    admission: ForwarderAdmission,
    links: Links,
    now: Instant,
}

/// What a requester gets: a place and the connection of the second hop.
type Carried = Result<(Place, ConnectionId), HopCode>;

impl Forwarder {
    fn new(is_on: bool, change: impl FnOnce(&mut ForwardingSettings)) -> Self {
        let now = Instant::now();
        let limits = limits(PathNetwork::Public, change);
        let prefixes = PrefixLengths::new(32, 56).expect("prefix lengths");
        let mut links = Links::new(PathNetwork::Public, HashSet::new());
        for number in 0..6_u16 {
            links.add(connection(number.into()), peer(TARGETS + number));
        }
        Self {
            admission: ForwarderAdmission::new(&limits, prefixes, is_on, now),
            links,
            now,
        }
    }

    /// The defaults with a rate that no test of a count reaches.
    fn counted() -> Self {
        Self::new(true, |settings| settings.request_burst = 64)
    }

    fn arrive(&mut self, address: &Multiaddr) -> Result<Place, HopCode> {
        self.admission.arrive(peer(2), address, self.now)
    }

    fn request(&mut self, address: &Multiaddr, target: PeerId) -> Carried {
        let mut place = self.arrive(address)?;
        let frame = frame(HopKind::Request, target);
        let link = self
            .admission
            .request(&mut place, &frame, &peer(OWN), &self.links)?;
        Ok((place, link))
    }

    /// The places that streams from `addresses` hold at once, with no frame.
    fn places(&mut self, addresses: impl IntoIterator<Item = Multiaddr>) -> usize {
        let arrived = addresses.into_iter().map(|address| self.arrive(&address));
        let held: Vec<_> = arrived.filter_map(Result::ok).collect();
        held.len()
    }

    /// The requests from `address` that the rate lets through now, with no place
    /// held.
    fn requests(&mut self, address: &Multiaddr) -> usize {
        (0..200).filter(|_| self.arrive(address).is_ok()).count()
    }

    /// The paths to `target` that requests from `addresses` hold at once.
    fn paths_to(
        &mut self,
        target: u16,
        addresses: impl IntoIterator<Item = Multiaddr>,
    ) -> Vec<(Place, ConnectionId)> {
        let asked = addresses
            .into_iter()
            .map(|address| self.request(&address, peer(TARGETS + target)));
        asked.filter_map(Result::ok).collect()
    }
}

fn code<T>(answer: Result<T, HopCode>) -> Option<HopCode> {
    answer.err()
}

#[test]
fn the_second_hop_opens_on_the_link_of_the_target_that_the_frame_names() {
    let mut forwarder = Forwarder::counted();
    for number in [0, 5, 3] {
        let carried = forwarder.request(&ipv4(number), peer(TARGETS + number));
        let link = carried.map(|(_, link)| link);
        assert_eq!(link, Ok(connection(number.into())));
    }
}

#[test]
fn a_node_with_the_switch_off_refuses_before_it_reads_and_counts_it() {
    let mut off = Forwarder::new(false, |_| {});
    for refused in 1..=20 {
        assert_eq!(code(off.arrive(&ipv4(1))), Some(ForwardingOff));
        assert_eq!(off.admission.refused(), refused);
    }
}

#[test]
fn only_a_refusal_of_the_switch_is_counted() {
    let mut forwarder = Forwarder::counted();
    let unknown = forwarder.request(&ipv4(1), peer(9));
    assert_eq!(code(unknown), Some(TargetUnavailable));
    assert_eq!(forwarder.admission.refused(), 0);
}

#[test]
fn a_target_without_a_link_is_unavailable_whatever_the_reason_is() {
    let mut forwarder = Forwarder::counted();
    forwarder.links.remove(connection(0));
    // A peer without a connection, and one whose link ended.
    for target in [peer(9), peer(TARGETS)] {
        let answer = forwarder.request(&ipv4(1), target);
        assert_eq!(code(answer), Some(TargetUnavailable));
    }
}

#[test]
fn no_end_of_the_first_hop_is_a_target() {
    let mut forwarder = Forwarder::counted();
    forwarder.links.add(connection(8), peer(2));
    for target in [peer(2), peer(OWN)] {
        let answer = forwarder.request(&ipv4(1), target);
        assert_eq!(code(answer), Some(NotAllowed));
    }
}

#[test]
fn a_delivery_is_no_request() {
    let mut forwarder = Forwarder::counted();
    let mut place = forwarder.arrive(&ipv4(1)).expect("a place");
    let delivery = frame(HopKind::Delivery, peer(OWN));
    let answer = forwarder
        .admission
        .request(&mut place, &delivery, &peer(OWN), &forwarder.links);
    assert_eq!(answer, Err(Malformed));
}

#[test]
fn a_node_holds_16_paths_and_a_stream_counts_before_its_frame() {
    let mut forwarder = Forwarder::counted();
    let mut held: Vec<_> = (0..16).map(|host| forwarder.arrive(&ipv4(host))).collect();
    assert!(held.iter().all(Result::is_ok));
    assert_eq!(code(forwarder.arrive(&ipv4(99))), Some(Busy));

    held.pop();
    assert!(forwarder.arrive(&ipv4(99)).is_ok(), "a place came back");

    let mut small = Forwarder::new(true, |settings| settings.max_paths = 1);
    assert_eq!(small.places((0..9).map(ipv4)), 1);
}

#[test]
fn one_source_has_an_eighth_of_the_paths_at_each_level() {
    let mut forwarder = Forwarder::counted();
    assert_eq!(forwarder.places((0..9).map(|_| ipv4(1))), 2);
    assert_eq!(forwarder.places((0..9).map(|_| ipv6(1, 1))), 2, "one /56");
    let site = (0..9).map(|subnet| ipv6(1, subnet));
    assert_eq!(forwarder.places(site), 2, "one /48");
    let allocation = (0..20).map(|site| ipv6(site, 1));
    assert_eq!(forwarder.places(allocation), 8, "one /32");
}

#[test]
fn a_target_has_four_paths() {
    let mut forwarder = Forwarder::counted();
    let mut held = forwarder.paths_to(0, (0..4).map(ipv4));
    assert_eq!(held.len(), 4);
    let fifth = forwarder.request(&ipv4(9), peer(TARGETS));
    assert_eq!(code(fifth), Some(TargetUnavailable));
    assert!(forwarder.request(&ipv4(9), peer(TARGETS + 1)).is_ok());

    held.pop();
    assert!(forwarder.request(&ipv4(9), peer(TARGETS)).is_ok());
}

#[test]
fn a_source_has_one_path_to_a_target_at_each_level() {
    let mut forwarder = Forwarder::counted();
    let held = forwarder.paths_to(0, [ipv4(1)]);
    assert_eq!(held.len(), 1);
    let second = forwarder.request(&ipv4(1), peer(TARGETS));
    assert_eq!(code(second), Some(TargetUnavailable));
    assert!(forwarder.request(&ipv4(1), peer(TARGETS + 1)).is_ok());

    let site = forwarder.paths_to(1, [ipv6(1, 1), ipv6(1, 2)]);
    assert_eq!(site.len(), 1, "one /48");
    let allocation = forwarder.paths_to(2, (0..4).map(|site| ipv6(site, 1)));
    assert_eq!(allocation.len(), 2, "one /32");
}

#[test]
fn a_source_asks_eight_times_and_then_six_times_a_minute() {
    let mut forwarder = Forwarder::new(true, |_| {});
    assert_eq!(forwarder.requests(&ipv4(1)), 8);
    assert_eq!(code(forwarder.arrive(&ipv4(1))), Some(Busy));
    assert_eq!(forwarder.requests(&ipv4(2)), 8, "another source");
    let site = (0..=u8::MAX).filter(|subnet| forwarder.arrive(&ipv6(1, *subnet)).is_ok());
    assert_eq!(site.count(), 8, "one /48");
    let allocation = (2..200).filter(|site| forwarder.arrive(&ipv6(*site, 1)).is_ok());
    assert_eq!(allocation.count(), 32 - 8, "one /32");

    forwarder.now += Duration::from_secs(10);
    assert_eq!(forwarder.requests(&ipv4(1)), 1);
    forwarder.now += Duration::from_secs(60);
    assert_eq!(forwarder.requests(&ipv4(1)), 6);
}

/// The count of the paths comes before the rate, so what it refuses costs the
/// source no request.
#[test]
fn a_request_over_the_count_of_the_paths_takes_nothing_from_the_rate() {
    let mut forwarder = Forwarder::new(true, |_| {});
    let held = [forwarder.arrive(&ipv4(1)), forwarder.arrive(&ipv4(1))];
    assert!(held.iter().all(Result::is_ok));
    for _ in 0..20 {
        assert_eq!(code(forwarder.arrive(&ipv4(1))), Some(Busy));
    }
    drop(held);
    assert_eq!(forwarder.requests(&ipv4(1)), 6);
}

#[test]
fn a_source_that_used_up_its_bytes_of_the_day_gets_no_place() {
    let mut forwarder = Forwarder::counted();
    let place = forwarder.arrive(&ipv4(1)).expect("a place");
    let now = forwarder.now;
    let carried = forwarder.admission.carry(&place, 2 * GIB, now);
    assert_eq!(carried, GIB + GIB / 4, "an eighth of the day");
    assert_eq!(forwarder.admission.carry(&place, 1, now), 0);

    assert_eq!(code(forwarder.arrive(&ipv4(1))), Some(Busy));
    assert!(forwarder.arrive(&ipv4(2)).is_ok(), "another source");
}
