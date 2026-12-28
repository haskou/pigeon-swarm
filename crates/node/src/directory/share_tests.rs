// SPDX-License-Identifier: AGPL-3.0-only
//! The share of publishes per source prefix at the level of the service and its
//! stores (spec 4.5).

use std::num::NonZeroUsize;

use libp2p::PeerId;
use pigeon_proto::directory::{DirectoryResponse, RecordKind};

use super::stores::DirectoryStores;
use super::test_support::{
    Account, Fixture, answer, fetch, open_admission, publish, roomy_limits, users_limits,
};
use super::{Admitted, Requester};
use crate::connection_gate::{SourceKeys, SourcePrefix};
use crate::records::gate_tests::support::{Saturated, gate_of};
use crate::records::handle_entry::HandleStoreSetup;
use crate::records::identity_doc::NetworkAdmission;
use crate::records::verification_gate::roomy_gate_for_tests;

fn one() -> NonZeroUsize {
    NonZeroUsize::MIN
}

#[test]
fn a_stale_publish_counts_against_its_own_prefix_and_no_other() {
    let gate = gate_of(1, 1);
    let node = Fixture::with_gate_and_share(open_admission(10), gate.clone(), one());
    let alice = Account::alice();
    node.admit(&alice);
    assert_eq!(
        node.send(publish(RecordKind::Profile, alice.profile(2, "Alice"))),
        DirectoryResponse::PublishRecord { version: 2 }
    );
    let (own, other) = (Fixture::requester(2), Fixture::requester(3));
    let stale = publish(RecordKind::Profile, alice.profile(1, "Alice"));
    // Every permit and the whole queue are taken: a request that needed a permit
    // would be dropped (`None`), so an answer is the proof that STALE needs none.
    let saturated = Saturated::of(&gate, 1, 1, alice.keys(), &alice.profile(1, "holder"));

    // Q: a publish below the stored version is answered STALE, takes no permit
    // of the global gate, and holds its place in the share of its prefix until
    // the answer is taken.
    let Admitted { request, share } = node.service.admit(&own, stale.clone()).unwrap();
    let answered = node.service.handle(&own, request);
    assert_eq!(answered, Some(DirectoryResponse::stale(2)));

    // P: the same prefix is over its share; another prefix is not.
    assert!(node.service.admit(&own, stale.clone()).is_none());
    assert!(node.service.admit(&other, stale.clone()).is_some());

    drop(share);
    assert!(node.service.admit(&own, stale).is_some());
    drop(saturated);
}

#[test]
fn an_identical_and_an_invalid_publish_count_against_their_own_prefix() {
    let node = Fixture::with_gate_and_share(open_admission(10), roomy_gate_for_tests(), one());
    let alice = Account::alice();
    node.admit(&alice);
    let record = alice.profile(1, "Alice");
    node.send(publish(RecordKind::Profile, record.clone()));
    let own = Fixture::requester(2);

    for request in [
        publish(RecordKind::Profile, record),
        publish(RecordKind::Profile, vec![0xFF; 4]),
    ] {
        let Admitted { request, share } = node.service.admit(&own, request).unwrap();
        assert!(node.service.handle(&own, request).is_some());
        assert_eq!(node.shares.in_flight_of(own.source), 1);
        drop(share);
        assert_eq!(node.shares.in_flight_of(own.source), 0);
    }
}

#[test]
fn every_service_of_one_node_counts_in_one_share() {
    let data = tempfile::tempdir().unwrap();
    let stores = DirectoryStores::open(
        &data.path().join("directory.db"),
        &PeerId::random(),
        NetworkAdmission::public(open_admission(10)),
        users_limits(),
        HandleStoreSetup::for_tests(),
        &roomy_gate_for_tests(),
        roomy_limits(NonZeroUsize::new(2).unwrap()),
    )
    .unwrap();
    let (first, second) = (stores.service(), stores.service());
    let requester = Requester {
        source: Some(SourceKeys::single_level(SourcePrefix::V4(1))),
        at: std::time::Instant::now(),
    };
    let request = publish(RecordKind::Profile, Vec::new());

    let _one = first.admit(&requester, request.clone()).unwrap();
    let _two = second.admit(&requester, request.clone()).unwrap();

    // Two services, one map: the third publish of the prefix is over the share
    // whichever service it meets.
    assert!(first.admit(&requester, request.clone()).is_none());
    assert!(second.admit(&requester, request).is_none());
    assert_eq!(stores.publish_shares().in_flight_of(requester.source), 2);
}

#[test]
fn a_fetch_is_answered_while_the_whole_share_is_held() {
    let node = Fixture::with_gate_and_share(open_admission(10), roomy_gate_for_tests(), one());
    let alice = Account::alice();
    node.admit(&alice);
    let own = Fixture::requester(2);
    let held = node
        .service
        .admit(&own, publish(RecordKind::Profile, Vec::new()))
        .unwrap();
    assert!(
        node.service
            .admit(&own, publish(RecordKind::Profile, Vec::new()))
            .is_none()
    );

    let fetched = answer(&node.service, &own, fetch(RecordKind::IdentityDoc, &alice));

    assert!(matches!(
        fetched,
        Some(DirectoryResponse::FetchRecord { .. })
    ));
    drop(held);
}

#[test]
fn the_share_of_a_node_started_from_flags_is_the_default_clamped_to_the_limit() {
    use clap::Parser as _;
    let data = tempfile::tempdir().unwrap();
    let config = crate::config::Config::try_parse_from([
        "pigeon-node",
        "--data-dir",
        data.path().to_str().unwrap(),
        "--max-concurrent-record-verifications",
        "1",
        "--allow-new-identities",
        "--max-identities",
        "1",
    ])
    .unwrap();
    let stores = DirectoryStores::open_for(&config, &PeerId::random()).unwrap();
    assert_eq!(stores.publish_shares().limit().get(), 1);
}

#[test]
fn a_share_dropped_early_is_not_free_while_the_request_is_handled() {
    let node = Fixture::with_gate_and_share(open_admission(10), roomy_gate_for_tests(), one());
    let alice = Account::alice();
    node.admit(&alice);
    let own = Fixture::requester(2);
    let Admitted { request, share } = node
        .service
        .admit(
            &own,
            publish(RecordKind::Profile, alice.profile(1, "Alice")),
        )
        .unwrap();

    drop(share);
    assert_eq!(node.shares.in_flight_of(own.source), 1);
    let answered = node.service.handle(&own, request);

    assert!(answered.is_some());
    assert_eq!(
        node.shares.in_flight_of(own.source),
        0,
        "freed by the handle"
    );
}

/// A `Profile` store that reads, inside `publish`, how many publishes the prefix
/// `source` has in flight: what a store sees while `handle` works.
struct ProfilesThatCountTheShare {
    shares: std::sync::Arc<std::sync::OnceLock<crate::directory::PublishShares>>,
    source: Option<SourceKeys>,
    seen: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

impl crate::records::profile::ProfileStore for ProfilesThatCountTheShare {
    fn publish(
        &self,
        _record: &[u8],
    ) -> Result<crate::records::RecordPublishOutcome, crate::records::RecordStoreError> {
        let in_flight = self
            .shares
            .get()
            .map_or(usize::MAX, |shares| shares.in_flight_of(self.source));
        self.seen
            .store(in_flight, std::sync::atomic::Ordering::SeqCst);
        Ok(crate::records::RecordPublishOutcome::Accepted { version: 1 })
    }

    fn fetch(
        &self,
        _account_id: &[u8; 32],
    ) -> Result<Option<Vec<u8>>, crate::records::RecordStoreError> {
        Ok(None)
    }
}

#[test]
fn a_store_sees_the_place_held_after_the_caller_dropped_its_share() {
    let cell = std::sync::Arc::new(std::sync::OnceLock::new());
    let seen = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(usize::MAX));
    let own = Fixture::requester(2);
    let profiles = ProfilesThatCountTheShare {
        shares: cell.clone(),
        source: own.source,
        seen: seen.clone(),
    };
    let (service, shares, _files) =
        super::test_support::service_over_profiles(std::sync::Arc::new(profiles), one());
    cell.set(shares.clone()).unwrap();
    let Admitted { request, share } = service
        .admit(&own, publish(RecordKind::Profile, vec![1, 2, 3]))
        .unwrap();

    // The caller lets go of its share before the store runs: the place is still
    // held by the request, inside `handle`, while the store works.
    drop(share);
    assert!(service.handle(&own, request).is_some());

    assert_eq!(seen.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(shares.in_flight_of(own.source), 0);
}
