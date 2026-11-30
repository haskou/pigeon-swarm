// SPDX-License-Identifier: AGPL-3.0-only
//! The resume of a recovery whose bundle step had started: the signed bundle
//! and batch are kept in the profile and sent again, byte for byte (ADR 0014
//! sections 2.6 and 2.9; ADR 0025 2.8.4, the recovery paragraph, point 2 case
//! 4). The `sdk` against the real `pigeon-node` binary: the profiles, the
//! records, the signatures and the node's checks are the real ones; the faults
//! of `FaultConnector` only stop a request or its answer, as a network does,
//! and the connector records the bundle and the batch that left.

use pigeon_sdk::recovery::GateResult;
use pigeon_store::error::{PrekeyError, StoreError};

use super::*;

/// Resumes the recovery of `seed` over `connector`, asking for `count`
/// one-time prekeys (a resend ignores the number).
pub(super) async fn resume_with<C: DirectoryConnector>(
    connector: &C,
    address: &str,
    seed: &str,
    path: &Path,
    count: usize,
) -> Result<pigeon_sdk::Recovered, RecoveryError> {
    let candidate = begin_recovery_in(
        &Libp2pConnector,
        address,
        seed,
        support::test_cost_environment(),
    )
    .await?;
    candidate
        .resume(connector, path, PASSWORD.as_bytes(), count, &SystemClock)
        .await
}

pub(super) async fn resume_over<C: DirectoryConnector>(
    connector: &C,
    address: &str,
    seed: &str,
    path: &Path,
) -> Result<pigeon_sdk::Recovered, RecoveryError> {
    resume_with(connector, address, seed, path, PREKEYS).await
}

/// A recovery whose `DeviceList` the node took and that `fault` stopped at the
/// bundle step. Returns the connector that carried it, which remembers what it
/// sent.
pub(super) async fn stopped_by(
    fault: Fault,
    address: &str,
    first: &FirstDevice,
    directory: &tempfile::TempDir,
) -> FaultConnector {
    let connector = FaultConnector::new(fault);
    let error = activate_via(&connector, address, &first.seed, &recovered_path(directory))
        .await
        .err()
        .unwrap();
    assert!(matches!(error, RecoveryError::Sdk(_)), "{error}");
    assert!(recovered_path(directory).exists());
    connector
}

/// The ids of the one-time prekeys a `PublishPrekeys` request names.
pub(super) fn batch_ids(request: &DirectoryRequest) -> Vec<u32> {
    let DirectoryRequest::PublishPrekeys(batch) = request else {
        panic!("not a batch: {request:?}");
    };
    batch.one_time_prekeys.iter().map(|key| key.id).collect()
}

/// The bundle and the batch a connector carried, once each.
pub(super) fn bundle_and_batch(connector: &FaultConnector) -> (DirectoryRequest, DirectoryRequest) {
    let mut bundles = connector.bundles_sent();
    let mut batches = connector.batches_sent();
    assert_eq!(bundles.len(), 1, "one bundle left");
    assert_eq!(batches.len(), 1, "one batch left");
    (bundles.remove(0), batches.remove(0))
}

#[tokio::test]
async fn a_recovery_stopped_after_the_bundle_was_refused_resumes_with_the_same_bytes_and_ends_with_bundle_and_prekeys_served()
 {
    let scene = RecoveryScene::start().await;
    let stopped = stopped_by(
        Fault::RefuseBundle,
        &scene.address,
        &scene.first,
        &scene.directory,
    )
    .await;
    let refused = stopped.bundles_sent();
    assert_eq!(refused.len(), 1);
    assert!(stopped.batches_sent().is_empty(), "the refusal came first");
    let connector = FaultConnector::new(Fault::Forward);

    let recovered = resume_over(
        &connector,
        &scene.address,
        &scene.first.seed,
        &recovered_path(&scene.directory),
    )
    .await
    .unwrap();

    assert_eq!(connector.bundles_sent(), refused, "the same bundle bytes");
    assert_eq!(connector.batches_sent().len(), 1);
    assert_eq!(connector.list_publishes.load(Ordering::SeqCst), 0);
    assert_eq!(recovered.published.one_time_prekeys_stored, 5);
    assert_eq!(recovered.published.one_time_prekeys_rejected, 0);
    let account_id = account_of(&scene.first.seed).account_id().unwrap();
    let resolved = resolved_device(&scene.address, &account_id, id(2)).await;
    assert_eq!(resolved.device().device_id(), id(2));
}

#[tokio::test]
async fn a_restart_between_the_two_publishes_sends_the_same_bundle_and_the_same_batch() {
    // The bundle is at the node and the batch never left; every handle is
    // dropped and a fresh `begin_recovery` starts the resume, as after a restart.
    let scene = RecoveryScene::start().await;
    let stopped = stopped_by(
        Fault::LoseBatchRequest,
        &scene.address,
        &scene.first,
        &scene.directory,
    )
    .await;
    let (bundle, batch) = bundle_and_batch(&stopped);
    drop(stopped);
    let connector = FaultConnector::new(Fault::Forward);

    let recovered = resume_over(
        &connector,
        &scene.address,
        &scene.first.seed,
        &recovered_path(&scene.directory),
    )
    .await
    .unwrap();

    assert_eq!(connector.bundles_sent(), vec![bundle]);
    assert_eq!(connector.batches_sent(), vec![batch]);
    assert_eq!(recovered.published.one_time_prekeys_stored, 5);
}

#[tokio::test]
async fn a_lost_answer_to_the_bundle_is_finished_by_the_same_bundle() {
    let scene = RecoveryScene::start().await;
    let stopped = stopped_by(
        Fault::LoseBundleAnswer,
        &scene.address,
        &scene.first,
        &scene.directory,
    )
    .await;
    let bundles = stopped.bundles_sent();
    assert_eq!(bundles.len(), 1);
    assert_eq!(stopped.batches_sent().len(), 0);
    let connector = FaultConnector::new(Fault::Forward);

    let recovered = resume_over(
        &connector,
        &scene.address,
        &scene.first.seed,
        &recovered_path(&scene.directory),
    )
    .await
    .unwrap();

    assert_eq!(
        connector.bundles_sent(),
        bundles,
        "the node held this bundle already and answers it as applied"
    );
    assert_eq!(recovered.published.one_time_prekeys_stored, 5);
}

#[tokio::test]
async fn a_lost_answer_to_the_batch_is_finished_by_the_same_batch_and_adds_no_key() {
    let scene = RecoveryScene::start().await;
    let stopped = stopped_by(
        Fault::LoseBatchAnswer,
        &scene.address,
        &scene.first,
        &scene.directory,
    )
    .await;
    let (bundle, batch) = bundle_and_batch(&stopped);
    let connector = FaultConnector::new(Fault::Forward);

    let recovered = resume_over(
        &connector,
        &scene.address,
        &scene.first.seed,
        &recovered_path(&scene.directory),
    )
    .await
    .unwrap();

    assert_eq!(connector.bundles_sent(), vec![bundle]);
    assert_eq!(connector.batches_sent(), vec![batch]);
    assert_eq!(recovered.published.one_time_prekeys_stored, 5);
    assert_eq!(recovered.published.one_time_prekeys_rejected, 0);
}

#[tokio::test]
async fn a_resent_batch_does_not_put_back_a_prekey_a_sender_took() {
    let scene = RecoveryScene::start().await;
    stopped_by(
        Fault::LoseBatchAnswer,
        &scene.address,
        &scene.first,
        &scene.directory,
    )
    .await;
    let account_id = *account_of(&scene.first.seed)
        .account_id()
        .unwrap()
        .as_bytes();
    let mut sender = directory_of(&scene.address).await;
    let taken = sender
        .fetch_bundle(account_id, 2)
        .await
        .unwrap()
        .one_time_prekey
        .unwrap();
    let connector = FaultConnector::new(Fault::Forward);

    let recovered = resume_over(
        &connector,
        &scene.address,
        &scene.first.seed,
        &recovered_path(&scene.directory),
    )
    .await
    .unwrap();

    assert_eq!(
        recovered.published.one_time_prekeys_stored, 4,
        "the pool is the node's, not the batch's"
    );
    let next = sender
        .fetch_bundle(account_id, 2)
        .await
        .unwrap()
        .one_time_prekey
        .unwrap();
    assert_ne!(
        next.id, taken.id,
        "the consumed key is not handed out again"
    );
}

#[tokio::test]
async fn the_private_halves_returned_are_the_ones_the_resent_batch_names() {
    let scene = RecoveryScene::start().await;
    let stopped = stopped_by(
        Fault::LoseBatchAnswer,
        &scene.address,
        &scene.first,
        &scene.directory,
    )
    .await;
    let (_, batch) = bundle_and_batch(&stopped);

    let recovered = resume_over(
        &FaultConnector::new(Fault::Forward),
        &scene.address,
        &scene.first.seed,
        &recovered_path(&scene.directory),
    )
    .await
    .unwrap();

    let mut named = batch_ids(&batch);
    let mut held = recovered.published.private_prekeys.one_time_prekey_ids();
    named.sort_unstable();
    held.sort_unstable();
    assert_eq!(named.len(), PREKEYS);
    assert_eq!(held, named);
}

#[tokio::test]
async fn a_resume_ignores_a_new_prekey_count_and_sends_the_kept_batch() {
    let scene = RecoveryScene::start().await;
    let stopped = stopped_by(
        Fault::LoseBatchRequest,
        &scene.address,
        &scene.first,
        &scene.directory,
    )
    .await;
    let (_, batch) = bundle_and_batch(&stopped);
    let connector = FaultConnector::new(Fault::Forward);

    let recovered = resume_with(
        &connector,
        &scene.address,
        &scene.first.seed,
        &recovered_path(&scene.directory),
        PREKEYS - 3,
    )
    .await
    .unwrap();

    assert_eq!(connector.batches_sent(), vec![batch]);
    assert_eq!(recovered.published.one_time_prekeys_stored, 5);
}

/// Opens the profile a recovery left in `directory`, as the next start does.
pub(super) fn open_recovered(directory: &tempfile::TempDir, seed: &str) -> Profile {
    Profile::open_or_create_as_device_in(
        &recovered_path(directory),
        PASSWORD.as_bytes(),
        seed.as_bytes(),
        id(2),
        &support::test_cost_environment(),
    )
    .unwrap()
}

/// Publishes to `to` the records of the account of `seed` that `from` serves.
pub(super) async fn relay_account(from: &str, to: &str, seed: &str) {
    let account_id = *account_of(seed).account_id().unwrap().as_bytes();
    let mut source = directory_of(from).await;
    let mut target = directory_of(to).await;
    let identity_doc = source
        .fetch_record(FetchKind::IdentityDoc, account_id)
        .await
        .unwrap();
    // The relay holds the seed and no profile: the list leaves by the exit of
    // a recovery.
    let device_list = source
        .fetch_device_list(account_id)
        .await
        .unwrap()
        .for_recovery(&crate::support::test_seed::from_provisioning(seed.as_bytes()).unwrap())
        .unwrap();
    let sender = crate::support::TestSender::new();
    for (kind, record) in [
        (RecordKind::IdentityDoc, identity_doc),
        (RecordKind::DeviceList, device_list),
    ] {
        target
            .publish_record(kind, record, sender.permit())
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn a_publication_signed_for_another_node_is_refused_and_no_request_reaches_it() {
    let (_node, address) = NodeProcess::busy_identities();
    let (_other_node, other_address) = NodeProcess::busy_identities();
    let first = first_device(&address).await;
    let directory = tempfile::tempdir().unwrap();
    stopped_by(Fault::LoseBatchRequest, &address, &first, &directory).await;
    relay_account(&address, &other_address, &first.seed).await;
    let at_other = FaultConnector::new(Fault::Forward);

    let error = resume_over(
        &at_other,
        &other_address,
        &first.seed,
        &recovered_path(&directory),
    )
    .await
    .err()
    .unwrap();

    let shown = error.to_string();
    let RecoveryError::PublicationForAnotherNode {
        node_address,
        node_peer_id,
        may_move_after,
    } = error
    else {
        panic!("another error: {error}");
    };
    assert_eq!(node_address, address);
    assert!(
        shown.contains(&address),
        "the message names the node: {shown}"
    );
    assert!(
        shown.contains(&may_move_after.to_string()),
        "the message names the time: {shown}"
    );
    assert_eq!(node_peer_id, directory_of(&address).await.node_peer_id());
    assert_eq!(at_other.requests_sent(), 0);
    // The first refusal is stored, on the clock of the call: the other node is
    // served 24 hours after it.
    let status = open_recovered(&directory, &first.seed)
        .publication_status()
        .unwrap();
    let first_refusal = status
        .first_refusal_at
        .expect("the first refusal is stored");
    assert_eq!(may_move_after, first_refusal + 86_400);
    assert_eq!(status.may_move_after, Some(may_move_after));
    // The record stayed: the node it is signed for ends the recovery.
    let at_first = FaultConnector::new(Fault::Forward);
    let recovered = resume_over(
        &at_first,
        &address,
        &first.seed,
        &recovered_path(&directory),
    )
    .await
    .unwrap();
    assert_eq!(recovered.published.one_time_prekeys_stored, 5);
}

#[tokio::test]
async fn a_resume_after_a_resumed_publication_finished_is_refused_before_any_request() {
    let scene = RecoveryScene::start().await;
    stopped_by(
        Fault::LoseBatchAnswer,
        &scene.address,
        &scene.first,
        &scene.directory,
    )
    .await;
    resume_over(
        &FaultConnector::new(Fault::Forward),
        &scene.address,
        &scene.first.seed,
        &recovered_path(&scene.directory),
    )
    .await
    .unwrap();
    let connector = FaultConnector::new(Fault::Forward);

    let error = resume_over(
        &connector,
        &scene.address,
        &scene.first.seed,
        &recovered_path(&scene.directory),
    )
    .await
    .err()
    .unwrap();

    assert!(matches!(
        error,
        RecoveryError::Sdk(SdkError::Store(StoreError::Prekey(
            PrekeyError::PrivatePrekeysAlreadyHeld
        )))
    ));
    assert_eq!(connector.requests_sent(), 0);
}

#[tokio::test]
async fn a_resume_after_a_complete_activation_is_refused_before_any_request() {
    let scene = RecoveryScene::start().await;
    activate(
        &scene.address,
        &scene.first.seed,
        &recovered_path(&scene.directory),
    )
    .await
    .unwrap();
    let connector = FaultConnector::new(Fault::Forward);

    let error = resume_over(
        &connector,
        &scene.address,
        &scene.first.seed,
        &recovered_path(&scene.directory),
    )
    .await
    .err()
    .unwrap();

    assert!(matches!(
        error,
        RecoveryError::Sdk(SdkError::Store(StoreError::Prekey(
            PrekeyError::PrivatePrekeysAlreadyHeld
        )))
    ));
    assert_eq!(connector.requests_sent(), 0);

    // The refusal left no record behind: a record beside the held private
    // prekeys would read as an interrupted publication and send a bundle.
    let again = resume_over(
        &connector,
        &scene.address,
        &scene.first.seed,
        &recovered_path(&scene.directory),
    )
    .await
    .err()
    .unwrap();
    assert!(matches!(
        again,
        RecoveryError::Sdk(SdkError::Store(StoreError::Prekey(
            PrekeyError::PrivatePrekeysAlreadyHeld
        )))
    ));
    assert_eq!(connector.requests_sent(), 0);
}

#[tokio::test]
async fn a_list_that_revokes_the_key_during_the_stop_resends_nothing_and_keeps_the_record() {
    let scene = RecoveryScene::start().await;
    stopped_by(
        Fault::LoseBatchAnswer,
        &scene.address,
        &scene.first,
        &scene.directory,
    )
    .await;
    let served = served_list(&scene.address, &scene.first.seed).await;
    let own_key = served.devices().active_key(id(2)).unwrap();
    let mut revoking = served.devices().clone();
    revoking.revoke(&own_key).unwrap();
    publish_list(&scene.address, &scene.first.seed, 3, &revoking).await;
    let connector = FaultConnector::new(Fault::Forward);

    let outcome = resume_over(
        &connector,
        &scene.address,
        &scene.first.seed,
        &recovered_path(&scene.directory),
    )
    .await;

    assert!(matches!(outcome, Err(RecoveryError::ListingNotConfirmed)));
    assert_eq!(connector.requests_sent(), 0);
    assert!(recovered_path(&scene.directory).exists());
}

/// A list that gives `sibling_is_smaller`'s sibling key the id of the profile
/// during the stop: a resume resends nothing.
async fn assert_sibling_during_the_stop_resends_nothing(sibling_is_smaller: bool) {
    let scene = RecoveryScene::start().await;
    stopped_by(
        Fault::LoseBatchAnswer,
        &scene.address,
        &scene.first,
        &scene.directory,
    )
    .await;
    let served = served_list(&scene.address, &scene.first.seed).await;
    let own_key = served.devices().active_key(id(2)).unwrap();
    let first_key = served.devices().active_key(id(1)).unwrap();
    let sibling = loop {
        let key = sibling_key();
        if (key.serialize() < own_key.serialize()) == sibling_is_smaller {
            break key;
        }
    };
    let mut other = DeviceSet::new();
    other.add(id(1), first_key).unwrap();
    other.add(id(2), sibling).unwrap();
    let both = served.devices().merge(&other).unwrap();
    publish_list(&scene.address, &scene.first.seed, 3, &both).await;
    let connector = FaultConnector::new(Fault::Forward);

    let outcome = resume_over(
        &connector,
        &scene.address,
        &scene.first.seed,
        &recovered_path(&scene.directory),
    )
    .await;

    assert!(matches!(outcome, Err(RecoveryError::ListingNotConfirmed)));
    assert_eq!(connector.requests_sent(), 0);
}

#[tokio::test]
async fn a_smaller_key_beside_it_under_the_id_during_the_stop_resends_nothing() {
    assert_sibling_during_the_stop_resends_nothing(true).await;
}

#[tokio::test]
async fn a_larger_key_beside_it_under_the_id_during_the_stop_resends_nothing() {
    assert_sibling_during_the_stop_resends_nothing(false).await;
}

#[tokio::test]
async fn a_refused_resend_keeps_the_record_and_the_profile_and_the_next_resume_sends_the_same_bytes()
 {
    let scene = RecoveryScene::start().await;
    let stopped = stopped_by(
        Fault::LoseBatchAnswer,
        &scene.address,
        &scene.first,
        &scene.directory,
    )
    .await;
    let (bundle, batch) = bundle_and_batch(&stopped);
    let refusing = FaultConnector::new(Fault::RefuseBundle);

    let refused = resume_over(
        &refusing,
        &scene.address,
        &scene.first.seed,
        &recovered_path(&scene.directory),
    )
    .await;

    assert!(matches!(refused, Err(RecoveryError::Sdk(_))));
    assert_eq!(refusing.bundles_sent(), vec![bundle.clone()]);
    let connector = FaultConnector::new(Fault::Forward);
    let recovered = resume_over(
        &connector,
        &scene.address,
        &scene.first.seed,
        &recovered_path(&scene.directory),
    )
    .await
    .unwrap();
    assert_eq!(connector.bundles_sent(), vec![bundle]);
    assert_eq!(connector.batches_sent(), vec![batch]);
    assert_eq!(recovered.published.one_time_prekeys_stored, 5);
}

#[tokio::test]
async fn a_finishing_stopped_at_the_bundle_is_ended_by_a_resume_with_the_same_bytes() {
    let scene = RecoveryScene::start().await;
    // The list is at the node, its answer was lost: the listing is unconfirmed.
    stopped_by(
        Fault::LoseListAnswer,
        &scene.address,
        &scene.first,
        &scene.directory,
    )
    .await;
    let finishing = FaultConnector::new(Fault::RefuseBundle);
    let candidate = begin_recovery_in(
        &Libp2pConnector,
        &scene.address,
        &scene.first.seed,
        support::test_cost_environment(),
    )
    .await
    .unwrap();
    let error = candidate
        .finish(
            &finishing,
            &recovered_path(&scene.directory),
            PASSWORD.as_bytes(),
            GateResult::PasswordVerified,
            PREKEYS,
            &SystemClock,
        )
        .await
        .err()
        .unwrap();
    assert!(matches!(error, RecoveryError::Sdk(_)), "{error}");
    let refused = finishing.bundles_sent();
    assert_eq!(refused.len(), 1);
    // The listing was confirmed on the way: the finishing no longer applies.
    let again = begin_recovery_in(
        &Libp2pConnector,
        &scene.address,
        &scene.first.seed,
        support::test_cost_environment(),
    )
    .await
    .unwrap()
    .finish(
        &FaultConnector::new(Fault::Forward),
        &recovered_path(&scene.directory),
        PASSWORD.as_bytes(),
        GateResult::PasswordVerified,
        PREKEYS,
        &SystemClock,
    )
    .await
    .err()
    .unwrap();
    assert!(matches!(again, RecoveryError::ListingAlreadyConfirmed));
    let connector = FaultConnector::new(Fault::Forward);

    resume_over(
        &connector,
        &scene.address,
        &scene.first.seed,
        &recovered_path(&scene.directory),
    )
    .await
    .unwrap();

    assert_eq!(connector.bundles_sent(), refused, "the same bundle bytes");
}

#[tokio::test]
async fn a_resume_on_a_profile_no_recovery_made_is_refused_before_any_request() {
    let scene = RecoveryScene::start().await;
    // The profile of a device that was not made by a recovery (a linked new
    // device, for example), at the id the list gives a new device.
    drop(
        Profile::open_or_create_as_device_in(
            &recovered_path(&scene.directory),
            PASSWORD.as_bytes(),
            scene.first.seed.as_bytes(),
            id(2),
            &support::test_cost_environment(),
        )
        .unwrap(),
    );
    let connector = FaultConnector::new(Fault::Forward);

    let error = resume_over(
        &connector,
        &scene.address,
        &scene.first.seed,
        &recovered_path(&scene.directory),
    )
    .await
    .err()
    .unwrap();

    assert!(
        matches!(error, RecoveryError::NotARecoveryLeftover),
        "{error}"
    );
    assert_eq!(connector.requests_sent(), 0);
}

/// A recovery stopped after the bundle reached the node and its batch answer was
/// lost, then a purge of the key at the node: the key was active, a larger key
/// took its id (the node purges this key's bundle and keeps its floor), then
/// that key was revoked and this key is active again. The resent bundle is at
/// the floor, so the node answers `STALE` (ADR 0014 section 2.6 rule (b)).
/// Returns the connector that carried the stop, and the bundle and batch it
/// left.
pub(super) async fn purged_after_a_stop(
    address: &str,
    first: &FirstDevice,
    directory: &tempfile::TempDir,
) -> (DirectoryRequest, DirectoryRequest) {
    let stopped = stopped_by(Fault::LoseBatchAnswer, address, first, directory).await;
    let kept = bundle_and_batch(&stopped);
    let served = served_list(address, &first.seed).await;
    let own_key = served.devices().active_key(id(2)).unwrap();
    let first_key = served.devices().active_key(id(1)).unwrap();
    let larger = loop {
        let key = sibling_key();
        if key.serialize() > own_key.serialize() {
            break key;
        }
    };
    let mut other = DeviceSet::new();
    other.add(id(1), first_key).unwrap();
    other.add(id(2), larger).unwrap();
    let holds_the_id = served.devices().merge(&other).unwrap();
    publish_list(address, &first.seed, 3, &holds_the_id).await;
    let mut revoked = holds_the_id.clone();
    revoked.revoke(&larger).unwrap();
    publish_list(address, &first.seed, 4, &revoked).await;
    kept
}

/// The version of the bundle a `PublishBundle` request carries.
pub(super) fn bundle_version(request: &DirectoryRequest) -> u64 {
    let DirectoryRequest::PublishBundle(bundle) = request else {
        panic!("not a bundle: {request:?}");
    };
    bundle.version
}

/// The sequence of the batch a `PublishPrekeys` request carries.
pub(super) fn batch_sequence(request: &DirectoryRequest) -> u64 {
    let DirectoryRequest::PublishPrekeys(batch) = request else {
        panic!("not a batch: {request:?}");
    };
    batch.sequence
}

#[tokio::test]
async fn a_stale_answer_to_a_resend_after_a_purge_is_signed_again_and_the_node_serves_the_new_bundle_and_a_new_key()
 {
    let scene = RecoveryScene::start().await;
    let (bundle, batch) = purged_after_a_stop(&scene.address, &scene.first, &scene.directory).await;
    let connector = FaultConnector::new(Fault::Forward);

    let recovered = resume_over(
        &connector,
        &scene.address,
        &scene.first.seed,
        &recovered_path(&scene.directory),
    )
    .await
    .unwrap();

    let bundles = connector.bundles_sent();
    assert_eq!(
        bundles.len(),
        2,
        "the kept bundle, then the one signed again"
    );
    assert_eq!(
        bundles[0], bundle,
        "the kept bytes went first and were stale"
    );
    assert_eq!(
        bundle_version(&bundles[1]),
        2,
        "the floor of the node plus one"
    );
    let batches = connector.batches_sent();
    assert_eq!(batches.len(), 1, "the kept batch is not sent after a purge");
    assert_eq!(batch_sequence(&batches[0]), 2);
    let kept_ids = batch_ids(&batch);
    let new_ids = batch_ids(&batches[0]);
    assert_eq!(new_ids.len(), kept_ids.len());
    assert!(
        new_ids.iter().all(|id| !kept_ids.contains(id)),
        "no one-time key of the kept batch is published again"
    );
    assert_eq!(connector.list_publishes.load(Ordering::SeqCst), 0);
    assert_eq!(recovered.published.one_time_prekeys_stored, 5);
    assert_eq!(recovered.published.one_time_prekeys_rejected, 0);
    let mut held = recovered.published.private_prekeys.one_time_prekey_ids();
    let mut expected: Vec<u32> = kept_ids.iter().chain(&new_ids).copied().collect();
    held.sort_unstable();
    expected.sort_unstable();
    assert_eq!(
        held, expected,
        "the private halves of both batches are held"
    );
    let account_id = *account_of(&scene.first.seed)
        .account_id()
        .unwrap()
        .as_bytes();
    let fetched = directory_of(&scene.address)
        .await
        .fetch_bundle(account_id, 2)
        .await
        .unwrap();
    assert_eq!(fetched.bundle.version, 2, "the node serves the new bundle");
    let served_key = fetched.one_time_prekey.unwrap();
    assert!(
        new_ids.contains(&served_key.id),
        "the node serves a key of the new batch"
    );
}

#[tokio::test]
async fn a_profile_with_a_publication_in_progress_opens_as_an_identity_and_still_resumes() {
    let scene = RecoveryScene::start().await;
    let stopped = stopped_by(
        Fault::LoseBatchAnswer,
        &scene.address,
        &scene.first,
        &scene.directory,
    )
    .await;
    let (bundle, _) = bundle_and_batch(&stopped);

    // The listing is confirmed, so the profile opens as the identity of a
    // device; the publication in progress does not stand in the way.
    drop(
        Profile::open_existing_in(
            &recovered_path(&scene.directory),
            PASSWORD.as_bytes(),
            &support::test_cost_environment(),
        )
        .unwrap(),
    );
    let connector = FaultConnector::new(Fault::Forward);
    let recovered = resume_over(
        &connector,
        &scene.address,
        &scene.first.seed,
        &recovered_path(&scene.directory),
    )
    .await
    .unwrap();

    assert_eq!(connector.bundles_sent(), vec![bundle]);
    assert_eq!(recovered.published.one_time_prekeys_stored, 5);
}
