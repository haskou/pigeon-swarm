// SPDX-License-Identifier: AGPL-3.0-only
//! What a target takes: from which connections, how many paths, and for whom.

use std::{
    collections::HashSet,
    time::{Duration, Instant},
};

use pigeon_net::forwarding::{
    ForwardingSettings,
    PathNetwork::{self, Private, Public},
};
use pigeon_proto::member_forwarding::{HopCode, HopKind};

use super::{
    super::{Delivery, TargetAdmission},
    connection, frame, limits, peer,
};

/// The peer that the operator lists.
const LISTED: u16 = 50;

/// A target with the links 0, 1 and 2, whose clock stands still until a test moves
/// it.
struct Target {
    admission: TargetAdmission,
    now: Instant,
}

impl Target {
    fn new(
        network: PathNetwork,
        listed: &[u16],
        change: impl FnOnce(&mut ForwardingSettings),
    ) -> Self {
        let listed: HashSet<_> = listed.iter().map(|number| peer(*number)).collect();
        let mut admission = TargetAdmission::new(&limits(network, change), listed);
        for link in 0..3 {
            assert!(admission.link_opened(connection(link)));
        }
        Self {
            admission,
            now: Instant::now(),
        }
    }

    /// The defaults with an empty list.
    fn open() -> Self {
        Self::new(Public, &[], |_| {})
    }

    fn arrive(&mut self, link: usize) -> Result<Delivery, HopCode> {
        self.admission.arrive(connection(link), self.now)
    }

    /// A path on `link` for the requester that the forwarder names.
    fn named(&mut self, link: usize, requester: u16) -> Result<Delivery, HopCode> {
        let mut delivery = self.arrive(link)?;
        let frame = frame(HopKind::Delivery, peer(requester));
        let named = self.admission.named(&mut delivery, &frame)?;
        assert_eq!(named, peer(requester));
        Ok(delivery)
    }

    /// A path whose requester proved who it is.
    fn proven(&mut self, link: usize, requester: u16) -> Option<Delivery> {
        let mut delivery = self.named(link, requester).ok()?;
        let stays = self.admission.proven(&mut delivery, peer(requester));
        stays.then_some(delivery)
    }

    /// The deliveries on `link` that the rate lets through now, with no place held.
    fn deliveries(&mut self, link: usize) -> usize {
        (0..500).filter(|_| self.arrive(link).is_ok()).count()
    }
}

const REFUSED: Option<HopCode> = Some(HopCode::TargetUnavailable);

#[test]
fn a_connection_that_is_no_link_is_refused_before_anything_is_read() {
    let mut target = Target::open();
    assert_eq!(target.arrive(7).err(), REFUSED);
    assert!(target.arrive(2).is_ok());
    target.admission.link_closed(connection(2));
    assert_eq!(target.arrive(2).err(), REFUSED);
}

#[test]
fn a_node_has_three_links_and_eight_on_a_private_network() {
    for (network, most) in [(Public, 3), (Private, 8)] {
        let mut target = Target::new(network, &[], |_| {});
        for link in 3..most {
            assert!(target.admission.link_opened(connection(link)));
        }
        assert!(!target.admission.link_opened(connection(most)));
        assert_eq!(target.arrive(most).err(), REFUSED);
        target.admission.link_closed(connection(0));
        assert!(target.admission.link_opened(connection(most)));
    }
}

#[test]
fn a_link_carries_four_paths_and_a_stream_counts_before_its_frame() {
    let mut target = Target::open();
    let mut held: Vec<_> = (0..4).map(|_| target.arrive(0)).collect();
    assert!(held.iter().all(Result::is_ok));
    assert_eq!(target.arrive(0).err(), REFUSED);
    assert!(target.arrive(1).is_ok(), "another link");

    held.pop();
    assert!(target.arrive(0).is_ok(), "a place came back");
}

#[test]
fn a_link_brings_64_deliveries_and_then_60_in_a_minute() {
    let mut target = Target::open();
    assert_eq!(target.deliveries(0), 64);
    assert_eq!(target.arrive(0).err(), REFUSED);
    assert_eq!(target.deliveries(1), 64, "another link");
    target.now += Duration::from_secs(1);
    assert_eq!(target.deliveries(0), 1);
    target.now += Duration::from_secs(60);
    assert_eq!(target.deliveries(0), 60);
}

#[test]
fn a_delivery_over_the_paths_of_the_link_takes_nothing_from_its_rate() {
    let mut target = Target::open();
    let held: Vec<_> = (0..4).map(|_| target.arrive(0)).collect();
    for _ in 0..100 {
        assert_eq!(target.arrive(0).err(), REFUSED);
    }
    drop(held);
    assert_eq!(target.deliveries(0), 60);
}

#[test]
fn a_request_is_no_delivery() {
    let mut target = Target::open();
    let mut delivery = target.arrive(0).expect("a place");
    let request = frame(HopKind::Request, peer(9));
    let answer = target.admission.named(&mut delivery, &request);
    assert_eq!(answer.err(), REFUSED);
}

#[test]
fn a_requester_has_two_proven_paths_over_all_links() {
    let mut target = Target::open();
    let first = target.proven(0, 9).expect("a path");
    let _second = target.proven(1, 9).expect("a path");
    assert_eq!(target.named(2, 9).err(), REFUSED);
    assert!(target.proven(2, 8).is_some(), "another requester");

    drop(first);
    assert!(target.proven(2, 9).is_some(), "a place came back");
}

/// The name is a claim of the forwarder, so a hostile one that names an honest
/// requester takes nothing from it.
#[test]
fn a_name_without_a_proof_uses_up_nothing_of_the_named_peer() {
    let mut target = Target::open();
    let claimed: Vec<_> = (0..3).map(|_| target.named(0, 9)).collect();
    assert!(claimed.iter().all(Result::is_ok));
    let proven = [target.proven(1, 9), target.proven(2, 9)];
    assert!(proven.iter().all(Option::is_some));
    // Two that it proved are its share, and the claims beside them add nothing.
    assert!(target.proven(1, 9).is_none());
}

/// Several handshakes of one requester can run at once, so the share is checked
/// again when each one is done.
#[test]
fn the_share_of_a_requester_is_checked_again_with_its_proof() {
    let mut target = Target::open();
    let mut held: Vec<_> = (0..3)
        .map(|link| target.named(link, 9).expect("a place"))
        .collect();
    let stays = held
        .iter_mut()
        .map(|delivery| target.admission.proven(delivery, peer(9)));
    assert_eq!(stays.collect::<Vec<_>>(), [true, true, false]);
}

#[test]
fn one_path_of_each_link_is_kept_for_the_listed_peers() {
    let mut target = Target::new(Public, &[LISTED], |_| {});
    let _strangers: Vec<_> = (1..=3)
        .map(|requester| target.proven(0, requester).expect("a path"))
        .collect();
    assert_eq!(target.named(0, 4).err(), REFUSED);
    // A forwarder can name a listed peer, but the handshake shows who it is.
    let mut claimed = target.named(0, LISTED).expect("the kept place");
    assert!(!target.admission.proven(&mut claimed, peer(4)));
    drop(claimed);
    assert!(target.proven(0, LISTED).is_some(), "the kept place");
}

#[test]
fn nothing_is_kept_without_a_list_or_with_one_path_for_a_link() {
    let mut open = Target::open();
    let strangers: Vec<_> = (1..=4)
        .filter_map(|requester| open.proven(0, requester))
        .collect();
    assert_eq!(strangers.len(), 4);
    assert_eq!(open.arrive(0).err(), REFUSED);

    let mut small = Target::new(Public, &[LISTED], |settings| settings.paths_per_link = 1);
    let stranger = small.proven(0, 1);
    assert!(stranger.is_some());
    assert_eq!(small.arrive(0).err(), REFUSED);
}
