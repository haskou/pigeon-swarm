// SPDX-License-Identifier: AGPL-3.0-only
//! A kept publication whose node never returns moves to another node 24 hours
//! after the first refusal (exit O1; ADR 0014 section 8, decision row "Re-sign
//! window and publication exits: values", and section 2.9). The `sdk` against
//! two real `pigeon-node` binaries: the profiles, the records, the signatures
//! and the nodes' checks are the real ones, so a batch signed for the wrong
//! node is refused by the node it reaches. The clock of the resume is a manual
//! one that starts at the time of the host, so the 24 hours pass in the test
//! and the open of a profile (on the host clock) never reaches a wipe.

use crate::support::bundle_wire::BundleDirectory;
use std::time::{Duration, UNIX_EPOCH};

use pigeon_platform::clock::{Clock, ManualClock};
use pigeon_proto::directory::{DeviceBundle, PrekeyBatch};
use pigeon_sdk::{PublicationStatus, profile::NodeFaultCause};

use super::resume_publication::{batch_ids, bundle_and_batch, open_recovered, relay_account};
use super::*;

/// 24 hours, the wait after the first refusal (ADR 0014 section 8, exit O1).
const DAY: u64 = 86_400;
/// 30 days, how long the keys of a replaced batch are kept (ADR 0014 section 8,
/// exit O1).
const THIRTY_DAYS: u64 = 2_592_000;

/// Two nodes that serve the account, a recovery whose bundle reached the first
/// one and whose batch (signed for it) never did, and the clock of the resumes.
struct Moving {
    _kept_node: NodeProcess,
    kept_address: String,
    _other_node: NodeProcess,
    other_address: String,
    first: FirstDevice,
    directory: tempfile::TempDir,
    stopped: FaultConnector,
    clock: ManualClock,
}

impl Moving {
    /// The kept publication holds a batch of the test's usual size.
    async fn new() -> Self {
        Self::with_batch_of(PREKEYS).await
    }

    /// The kept publication holds a batch of `count` one-time prekeys.
    async fn with_batch_of(count: usize) -> Self {
        let (kept_node, kept_address) = NodeProcess::busy_identities();
        let (other_node, other_address) = NodeProcess::busy_identities();
        let first = first_device(&kept_address).await;
        let directory = tempfile::tempdir().unwrap();
        let stopped = FaultConnector::new(Fault::LoseBatchRequest);
        let candidate = begin_recovery_in(
            &crate::support::connector(),
            &kept_address,
            &first.seed,
            support::test_cost_environment(),
        )
        .await
        .unwrap();
        let error = candidate
            .activate(
                &stopped,
                &recovered_path(&directory),
                PASSWORD.as_bytes(),
                count,
                &SystemClock,
            )
            .await
            .err()
            .unwrap();
        assert!(matches!(error, RecoveryError::Sdk(_)), "{error}");
        relay_account(&kept_address, &other_address, &first.seed).await;
        Self {
            _kept_node: kept_node,
            kept_address,
            _other_node: other_node,
            other_address,
            first,
            directory,
            stopped,
            clock: ManualClock::at(SystemClock.now()),
        }
    }

    /// The Unix seconds of the clock of the resumes.
    fn now(&self) -> u64 {
        self.clock
            .now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    fn advance(&self, seconds: u64) {
        self.clock.advance(Duration::from_secs(seconds));
    }

    /// Resumes at `address` over `connector`, on the clock of the test.
    async fn resume_at(
        &self,
        connector: &FaultConnector,
        address: &str,
    ) -> Result<pigeon_sdk::Recovered, RecoveryError> {
        let candidate = begin_recovery_in(
            &crate::support::connector(),
            address,
            &self.first.seed,
            support::test_cost_environment(),
        )
        .await?;
        candidate
            .resume(
                connector,
                &recovered_path(&self.directory),
                PASSWORD.as_bytes(),
                PREKEYS,
                &self.clock,
            )
            .await
    }

    /// Resumes at the other node over `connector`.
    async fn resume_at_other(
        &self,
        connector: &FaultConnector,
    ) -> Result<pigeon_sdk::Recovered, RecoveryError> {
        self.resume_at(connector, &self.other_address).await
    }

    /// The state the profile shows, read by opening it as the next start does.
    fn status(&self) -> PublicationStatus {
        open_recovered(&self.directory, &self.first.seed)
            .publication_status()
            .unwrap()
    }

    /// The bundle and the batch the recovery signed for the kept node.
    fn kept(&self) -> (DeviceBundle, PrekeyBatch) {
        let (bundle, batch) = bundle_and_batch(&self.stopped);
        (bundle_of(bundle), batch_of(batch))
    }

    async fn peer_id_of(address: &str) -> Vec<u8> {
        directory_of(address).await.node_peer_id()
    }
}

fn bundle_of(request: DirectoryRequest) -> DeviceBundle {
    let DirectoryRequest::PublishBundle(bundle) = request else {
        panic!("not a bundle: {request:?}");
    };
    *bundle
}

fn batch_of(request: DirectoryRequest) -> PrekeyBatch {
    let DirectoryRequest::PublishPrekeys(batch) = request else {
        panic!("not a batch: {request:?}");
    };
    *batch
}

/// The refusal of a resume at another node, as its fields.
fn for_another_node(
    outcome: Result<pigeon_sdk::Recovered, RecoveryError>,
) -> (String, Vec<u8>, u64) {
    match outcome {
        Err(RecoveryError::PublicationForAnotherNode {
            node_address,
            node_peer_id,
            may_move_after,
        }) => (node_address, node_peer_id, may_move_after),
        Err(other) => panic!("another error: {other}"),
        Ok(_) => panic!("the resume went through"),
    }
}

#[tokio::test]
async fn first_refusal_is_stored_once_and_a_later_refusal_keeps_it() {
    let moving = Moving::new().await;
    let first_refusal = moving.now();
    let (_, _, first_answer) = for_another_node(
        moving
            .resume_at_other(&FaultConnector::new(Fault::Forward))
            .await,
    );
    moving.advance(3_600);

    let (_, _, later_answer) = for_another_node(
        moving
            .resume_at_other(&FaultConnector::new(Fault::Forward))
            .await,
    );

    assert_eq!(first_answer, first_refusal + DAY);
    assert_eq!(
        later_answer,
        first_refusal + DAY,
        "the first refusal is kept"
    );
    assert_eq!(moving.status().first_refusal_at, Some(first_refusal));
}

#[tokio::test]
async fn at_first_plus_86399_the_move_is_refused_and_nothing_is_signed() {
    let moving = Moving::new().await;
    let first_refusal = moving.now();
    for_another_node(
        moving
            .resume_at_other(&FaultConnector::new(Fault::Forward))
            .await,
    );
    moving.advance(DAY - 1);
    let at_other = FaultConnector::new(Fault::Forward);

    let (node_address, _, may_move_after) =
        for_another_node(moving.resume_at_other(&at_other).await);

    assert_eq!(node_address, moving.kept_address);
    assert_eq!(may_move_after, first_refusal + DAY);
    assert_eq!(at_other.requests_sent(), 0, "a refusal makes no request");
    let status = moving.status();
    assert_eq!(
        status.pending_at.as_deref(),
        Some(moving.kept_address.as_str())
    );
    assert_eq!(status.retired_keys, 0, "nothing was signed or retired");
}

#[tokio::test]
async fn at_first_plus_86400_the_batch_moves() {
    let moving = Moving::new().await;
    let (kept_bundle, kept_batch) = moving.kept();
    for_another_node(
        moving
            .resume_at_other(&FaultConnector::new(Fault::Forward))
            .await,
    );
    moving.advance(DAY);
    let moved_at = moving.now();
    let at_other = FaultConnector::new(Fault::Forward);

    let recovered = moving.resume_at_other(&at_other).await.unwrap();

    let (bundle, batch) = bundle_and_batch(&at_other);
    assert_eq!(
        bundle_of(bundle),
        kept_bundle,
        "the kept bundle bytes, unchanged"
    );
    let batch = batch_of(batch);
    assert_eq!(
        batch.sequence,
        kept_batch.sequence + 1,
        "one above the kept batch"
    );
    assert_eq!(
        batch.one_time_prekeys.len(),
        kept_batch.one_time_prekeys.len()
    );
    let kept_ids: Vec<u32> = kept_batch
        .one_time_prekeys
        .iter()
        .map(|key| key.id)
        .collect();
    let new_ids: Vec<u32> = batch.one_time_prekeys.iter().map(|key| key.id).collect();
    assert!(
        new_ids.iter().all(|id| !kept_ids.contains(id)),
        "no kept key is published again"
    );
    // The other node verified the batch under its own peer id and took it.
    assert_eq!(recovered.published.one_time_prekeys_stored, 5);
    let account_id = *account_of(&moving.first.seed)
        .account_id()
        .unwrap()
        .as_bytes();
    let served = BundleDirectory::at(&moving.other_address)
        .await
        .fetch_bundle(account_id, 2)
        .await
        .unwrap();
    let served_key = served.one_time_prekey.expect("the other node serves a key");
    assert!(new_ids.contains(&served_key.id), "a key of the new batch");
    let status = recovered.identity.publication_status().unwrap();
    assert_eq!(status.first_refusal_at, None, "the first refusal ended");
    assert_eq!(status.pending_at, None, "the publication finished");
    assert_eq!(
        status.retired_keys,
        kept_ids.len(),
        "the kept batch is retired"
    );
    assert_eq!(status.next_wipe_at, Some(moved_at + THIRTY_DAYS));
}

#[tokio::test]
async fn after_the_move_a_call_at_the_old_node_is_refused_naming_the_new_one() {
    let moving = Moving::new().await;
    for_another_node(
        moving
            .resume_at_other(&FaultConnector::new(Fault::Forward))
            .await,
    );
    moving.advance(DAY);
    // The move is written, and its batch never reaches the other node.
    let lost = moving
        .resume_at_other(&FaultConnector::new(Fault::LoseBatchRequest))
        .await
        .err()
        .unwrap();
    assert!(matches!(lost, RecoveryError::Sdk(_)), "{lost}");
    let moved_at = moving.now();
    let at_kept = FaultConnector::new(Fault::Forward);

    let (node_address, node_peer_id, may_move_after) =
        for_another_node(moving.resume_at(&at_kept, &moving.kept_address).await);

    assert_eq!(node_address, moving.other_address);
    assert_eq!(
        node_peer_id,
        Moving::peer_id_of(&moving.other_address).await
    );
    assert_eq!(may_move_after, moved_at + DAY, "a new first refusal");
    assert_eq!(at_kept.requests_sent(), 0);
}

#[tokio::test]
async fn room_caps_the_count_and_no_room_signs_a_zero_key_batch() {
    // The kept batch fills the cap of held private keys, so the room is 0.
    let moving = Moving::with_batch_of(100).await;
    let (kept_bundle, _) = moving.kept();
    for_another_node(
        moving
            .resume_at_other(&FaultConnector::new(Fault::Forward))
            .await,
    );
    moving.advance(DAY);
    let at_other = FaultConnector::new(Fault::Forward);

    let recovered = moving.resume_at_other(&at_other).await.unwrap();

    let (bundle, batch) = bundle_and_batch(&at_other);
    assert_eq!(bundle_of(bundle), kept_bundle);
    assert!(batch_ids(&batch).is_empty(), "a batch of no keys");
    assert_eq!(recovered.published.one_time_prekeys_stored, 0);
    let status = recovered.identity.publication_status().unwrap();
    assert_eq!(status.retired_keys, 100);
}

#[tokio::test]
async fn a_stale_answer_to_the_kept_bundle_at_the_move_takes_one_resign_then_the_batch() {
    let moving = Moving::new().await;
    let (kept_bundle, kept_batch) = moving.kept();
    for_another_node(
        moving
            .resume_at_other(&FaultConnector::new(Fault::Forward))
            .await,
    );
    moving.advance(DAY);
    let at_other = FaultConnector::new(Fault::BundleStaleOnceAt(1));

    let recovered = moving.resume_at_other(&at_other).await.unwrap();

    let bundles: Vec<DeviceBundle> = at_other.bundles_sent().into_iter().map(bundle_of).collect();
    assert_eq!(bundles.len(), 2, "the kept bundle, then one re-sign");
    assert_eq!(bundles[0], kept_bundle);
    assert_eq!(bundles[1].version, kept_bundle.version + 1);
    let batches = at_other.batches_sent();
    assert_eq!(batches.len(), 1, "only the batch of the re-sign left");
    // The move signed one above the kept sequence, the re-sign one above that.
    assert_eq!(
        batch_of(batches[0].clone()).sequence,
        kept_batch.sequence + 2
    );
    assert_eq!(recovered.published.one_time_prekeys_stored, 5);
    let status = recovered.identity.publication_status().unwrap();
    assert_eq!(status.retired_keys, 10, "the kept batch and the moved one");
}

#[tokio::test]
async fn a_second_stale_answer_at_the_move_is_a_node_fault_and_signs_nothing_more() {
    let moving = Moving::new().await;
    for_another_node(
        moving
            .resume_at_other(&FaultConnector::new(Fault::Forward))
            .await,
    );
    moving.advance(DAY);
    let at_other = FaultConnector::new(Fault::BundleStaleAt(1));

    let error = moving.resume_at_other(&at_other).await.err().unwrap();

    let RecoveryError::Profile(ProfileError::PublicationNodeFault {
        node_address,
        cause,
    }) = error
    else {
        panic!("another error: {error}");
    };
    assert_eq!(
        node_address, moving.other_address,
        "the new node is at fault"
    );
    assert_eq!(cause, NodeFaultCause::StaleAfterResign);
    assert_eq!(at_other.bundles_sent().len(), 2, "one re-sign only");
    assert!(at_other.batches_sent().is_empty(), "no batch left");
}

#[tokio::test]
async fn a_return_to_the_old_node_before_24_h_finishes_it_and_leaves_no_retired_list() {
    let moving = Moving::new().await;
    let (_, kept_batch) = moving.kept();
    for_another_node(
        moving
            .resume_at_other(&FaultConnector::new(Fault::Forward))
            .await,
    );
    moving.advance(DAY - 1);
    let at_kept = FaultConnector::new(Fault::Forward);

    let recovered = moving
        .resume_at(&at_kept, &moving.kept_address)
        .await
        .unwrap();

    assert_eq!(
        batch_of(at_kept.batches_sent().remove(0)),
        kept_batch,
        "the kept bytes"
    );
    assert_eq!(recovered.published.one_time_prekeys_stored, 5);
    let status = recovered.identity.publication_status().unwrap();
    assert_eq!(
        status,
        PublicationStatus::default(),
        "no timer, no retired key"
    );
}

#[tokio::test]
async fn a_node_fault_at_the_kept_node_then_a_call_at_another_node_moves_after_24_h() {
    // A custodian of the kept batch that lies about its floor makes the user
    // wait 24 hours, and no more: then another node takes the publication.
    let moving = Moving::new().await;
    let lying = FaultConnector::new(Fault::BatchStaleAt(u64::MAX - 1));
    let fault = moving
        .resume_at(&lying, &moving.kept_address)
        .await
        .err()
        .unwrap();
    assert!(
        matches!(
            fault,
            RecoveryError::Profile(ProfileError::PublicationNodeFault {
                cause: NodeFaultCause::BeyondWindow,
                ..
            })
        ),
        "{fault}"
    );
    for_another_node(
        moving
            .resume_at_other(&FaultConnector::new(Fault::Forward))
            .await,
    );
    moving.advance(DAY);

    let recovered = moving
        .resume_at_other(&FaultConnector::new(Fault::Forward))
        .await
        .unwrap();

    assert_eq!(recovered.published.one_time_prekeys_stored, 5);
}
