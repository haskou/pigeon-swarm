// SPDX-License-Identifier: AGPL-3.0-only
//! Going on with an interrupted recovery, and the profile of a recovery that
//! stopped, on the real wire: the `sdk` against the real `pigeon-node` binary.
//! The profiles, the records, the signatures and the node's checks are the
//! real ones; the faults of `FaultConnector` only stop a request or its
//! answer, as a network does.

use crate::support::ids::{lower_key, sdk_device};
use pigeon_sdk::new_device_draft::ProfileEnvironment;
use pigeon_store::error::{KeyFileError, PrekeyError, StoreError};

use super::*;

/// The state of a recovery whose `DeviceList` the node took and whose answer
/// never arrived: the profile is on disk, the list is at the node, no bundle
/// and no prekeys were sent.
pub(super) async fn recovery_whose_list_answer_was_lost(
    address: &str,
    first: &FirstDevice,
    directory: &tempfile::TempDir,
) {
    let error = activate_via(
        &FaultConnector::new(Fault::LoseListAnswer),
        address,
        &first.seed,
        &recovered_path(directory),
    )
    .await
    .err()
    .unwrap();
    assert!(matches!(
        error,
        RecoveryError::Sdk(SdkError::Transport(TransportError::TimedOut))
    ));
}

/// Resumes the recovery of `seed` over `connector`.
pub(super) async fn resume_via<C: DirectoryConnector>(
    connector: &C,
    address: &str,
    seed: &str,
    path: &Path,
) -> Result<pigeon_sdk::Recovered, RecoveryError> {
    let candidate = begin_recovery_in(
        &crate::support::connector(),
        address,
        seed,
        support::test_cost_environment(),
    )
    .await?;
    candidate
        .resume(connector, path, PASSWORD.as_bytes(), PREKEYS, &SystemClock)
        .await
}

/// The ids of the active devices of the list the node serves.
async fn served_ids(address: &str, seed: &str) -> Vec<u8> {
    served_list(address, seed)
        .await
        .devices()
        .active()
        .into_iter()
        .map(|(device, _)| device.get())
        .collect()
}

#[tokio::test]
async fn a_recovery_that_stopped_after_its_list_was_taken_resumes_without_a_second_id_and_without_republishing_the_list()
 {
    let scene = RecoveryScene::start().await;
    recovery_whose_list_answer_was_lost(&scene.address, &scene.first, &scene.directory).await;
    assert_eq!(
        served_ids(&scene.address, &scene.first.seed).await,
        vec![1, 2]
    );
    // A new recovery would take the next free id, a second one for the device.
    let again = begin_recovery_in(
        &crate::support::connector(),
        &scene.address,
        &scene.first.seed,
        support::test_cost_environment(),
    )
    .await
    .unwrap();
    assert_eq!(again.device_id().unwrap(), sdk_device(id(3)));
    drop(again);
    let connector = FaultConnector::new(Fault::Forward);

    let recovered = resume_via(
        &connector,
        &scene.address,
        &scene.first.seed,
        &recovered_path(&scene.directory),
    )
    .await
    .unwrap();

    assert_eq!(connector.list_publishes.load(Ordering::SeqCst), 0);
    assert_eq!(recovered.device_list_version, 2);
    assert_eq!(recovered.published.one_time_prekeys_stored, 5);
    assert_eq!(recovered.published.one_time_prekeys_rejected, 0);
    let list = served_list(&scene.address, &scene.first.seed).await;
    assert_eq!(list.version(), 2);
    assert_eq!(
        served_ids(&scene.address, &scene.first.seed).await,
        vec![1, 2]
    );
    // The device is a peer under id 2: its bundle verifies under the key the
    // list holds for it.
    let account_id = account_of(&scene.first.seed).account_id().unwrap();
    let resolved = resolved_device(&scene.address, &account_id, id(2)).await;
    assert_eq!(resolved.device().device_id(), id(2));
    // The identity it hands back is the device of the profile that was kept.
    let own = recovered.identity.published_records().unwrap().unwrap();
    assert_eq!(own.device_list().version(), 2);
    drop(recovered);
    let reopened = Profile::open_or_create_as_device_in(
        &recovered_path(&scene.directory),
        PASSWORD.as_bytes(),
        scene.first.seed.as_bytes(),
        sdk_device(id(2)),
        &support::test_cost_environment(),
    )
    .unwrap();
    assert_eq!(reopened.device_id(), sdk_device(id(2)));
}

#[tokio::test]
async fn a_list_the_node_took_but_did_not_serve_back_resumes_on_the_kept_profile() {
    let scene = RecoveryScene::start().await;
    let error = activate_via(
        &FaultConnector::new(Fault::ServeOtherListBack),
        &scene.address,
        &scene.first.seed,
        &recovered_path(&scene.directory),
    )
    .await
    .err()
    .unwrap();
    assert!(matches!(error, RecoveryError::Sdk(SdkError::NotServedBack)));
    let connector = FaultConnector::new(Fault::Forward);

    let recovered = resume_via(
        &connector,
        &scene.address,
        &scene.first.seed,
        &recovered_path(&scene.directory),
    )
    .await
    .unwrap();

    assert_eq!(connector.list_publishes.load(Ordering::SeqCst), 0);
    assert_eq!(recovered.published.one_time_prekeys_stored, 5);
    assert_eq!(
        served_ids(&scene.address, &scene.first.seed).await,
        vec![1, 2]
    );
}

#[tokio::test]
async fn a_resume_after_a_resume_that_finished_is_refused_before_any_request() {
    let scene = RecoveryScene::start().await;
    recovery_whose_list_answer_was_lost(&scene.address, &scene.first, &scene.directory).await;
    resume_via(
        &crate::support::connector(),
        &scene.address,
        &scene.first.seed,
        &recovered_path(&scene.directory),
    )
    .await
    .unwrap();
    let connector = FaultConnector::new(Fault::Forward);

    let error = resume_via(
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
        RecoveryError::Sdk(error)
            if error == SdkError::from(StoreError::Prekey(PrekeyError::PrivatePrekeysAlreadyHeld))
    ));
    assert_eq!(connector.requests_sent(), 0);
}

// The old limit of this place (once the bundle step started, the resume
// refused the profile with `PrivatePrekeysAlreadyHeld`) is gone: the signed
// bytes are kept, and the resume sends them again. The same scene, flipped, is
// `resume_publication::a_recovery_stopped_after_the_bundle_was_refused_resumes_with_the_same_bytes_and_ends_with_bundle_and_prekeys_served`.

#[tokio::test]
async fn a_recovery_that_failed_before_any_request_leaves_the_path_free_and_a_resume_finds_nothing()
{
    let scene = RecoveryScene::start().await;
    activate_via(
        &FaultConnector::new(Fault::RefuseConnection),
        &scene.address,
        &scene.first.seed,
        &recovered_path(&scene.directory),
    )
    .await
    .err()
    .unwrap();
    assert_no_profile_at(&scene.directory);

    let error = resume_via(
        &FaultConnector::new(Fault::Forward),
        &scene.address,
        &scene.first.seed,
        &recovered_path(&scene.directory),
    )
    .await
    .err()
    .unwrap();

    assert!(matches!(
        error,
        RecoveryError::Profile(ProfileError::Store(cause))
            if cause.to_string() == StoreError::KeyFile(KeyFileError::NoProfile).to_string()
    ));
    // The resume made nothing, and the recovery starts clean on the path.
    assert_path_is_free_for_a_retry(&scene.address, &scene.first.seed, &scene.directory, id(2))
        .await;
}

#[tokio::test]
async fn a_profile_that_never_sent_its_list_is_not_resumed_and_the_id_is_not_burned() {
    let scene = RecoveryScene::start().await;
    // A stop between the creation of the profile and its first request.
    drop(
        Profile::open_or_create_as_device_in(
            &recovered_path(&scene.directory),
            PASSWORD.as_bytes(),
            scene.first.seed.as_bytes(),
            sdk_device(id(2)),
            &support::test_cost_environment(),
        )
        .unwrap(),
    );
    let connector = FaultConnector::new(Fault::Forward);

    let error = resume_via(
        &connector,
        &scene.address,
        &scene.first.seed,
        &recovered_path(&scene.directory),
    )
    .await
    .err()
    .unwrap();

    // No recovery made this profile (it has no mark), so the resume stops at
    // that fact before it asks what the list shows.
    assert!(matches!(error, RecoveryError::NotARecoveryLeftover));
    assert_eq!(connector.requests_sent(), 0);
    assert_eq!(
        served_list(&scene.address, &scene.first.seed)
            .await
            .version(),
        1
    );
    assert!(recovered_path(&scene.directory).exists());
    // Nothing of the node changed, so a recovery on another path takes id 2.
    let other = scene.directory.path().join("other.db");
    let retried = activate(&scene.address, &scene.first.seed, &other)
        .await
        .unwrap();
    assert_eq!(retried.device_list_version, 2);
    assert_eq!(
        served_ids(&scene.address, &scene.first.seed).await,
        vec![1, 2]
    );
}

#[tokio::test]
async fn a_resume_on_a_profile_no_recovery_made_is_refused_though_the_list_holds_another_key_under_its_id()
 {
    let scene = RecoveryScene::start().await;
    drop(
        Profile::open_or_create_as_device_in(
            &recovered_path(&scene.directory),
            PASSWORD.as_bytes(),
            scene.first.seed.as_bytes(),
            sdk_device(id(2)),
            &support::test_cost_environment(),
        )
        .unwrap(),
    );
    // A sibling took id 2 meanwhile.
    let first_key = scene
        .first
        .identity
        .published_records()
        .unwrap()
        .unwrap()
        .device_list()
        .devices()
        .active_key(sdk_device(id(1)))
        .map(|key| lower_key(&key))
        .unwrap();
    let mut sibling_list = DeviceSet::new();
    sibling_list.add(id(1), first_key).unwrap();
    sibling_list.add(id(2), sibling_key()).unwrap();
    publish_list(&scene.address, &scene.first.seed, 2, &sibling_list).await;
    let connector = FaultConnector::new(Fault::Forward);

    let error = resume_via(
        &connector,
        &scene.address,
        &scene.first.seed,
        &recovered_path(&scene.directory),
    )
    .await
    .err()
    .unwrap();

    // As above: no recovery made this profile. The list that holds another key
    // under the id is proven for a profile a recovery made by
    // `a_larger_key_that_holds_the_id_of_the_profile_is_not_confirmed`.
    assert!(matches!(error, RecoveryError::NotARecoveryLeftover));
    assert_eq!(connector.requests_sent(), 0);
}

#[tokio::test]
async fn a_resume_with_a_wrong_password_is_refused_before_any_request() {
    let scene = RecoveryScene::start().await;
    recovery_whose_list_answer_was_lost(&scene.address, &scene.first, &scene.directory).await;
    let connector = FaultConnector::new(Fault::Forward);
    let candidate = begin_recovery_in(
        &crate::support::connector(),
        &scene.address,
        &scene.first.seed,
        support::test_cost_environment(),
    )
    .await
    .unwrap();

    let error = candidate
        .resume(
            &connector,
            &recovered_path(&scene.directory),
            b"not the password",
            PREKEYS,
            &SystemClock,
        )
        .await
        .err()
        .unwrap();

    assert!(matches!(
        error,
        RecoveryError::Profile(ProfileError::Protection(_))
    ));
    assert_eq!(connector.requests_sent(), 0);
}

#[tokio::test]
async fn an_internal_refusal_after_the_node_stored_the_list_keeps_the_profile_and_resumes() {
    let scene = RecoveryScene::start().await;

    let error = activate_via(
        &FaultConnector::new(Fault::InternalAfterStoring),
        &scene.address,
        &scene.first.seed,
        &recovered_path(&scene.directory),
    )
    .await
    .err()
    .unwrap();

    // The key is listed at the node: removing the profile would have left it
    // without a holder.
    assert!(matches!(
        error,
        RecoveryError::Sdk(SdkError::Transport(TransportError::DirectoryRefused {
            code: ErrorCode::Internal,
            ..
        }))
    ));
    assert!(recovered_path(&scene.directory).exists());
    assert_eq!(
        served_ids(&scene.address, &scene.first.seed).await,
        vec![1, 2]
    );
    let recovered = resume_via(
        &crate::support::connector(),
        &scene.address,
        &scene.first.seed,
        &recovered_path(&scene.directory),
    )
    .await
    .unwrap();
    assert_eq!(recovered.published.one_time_prekeys_stored, 5);
}

#[tokio::test]
async fn an_internal_refusal_keeps_the_profile_even_when_the_node_stored_nothing() {
    let scene = RecoveryScene::start().await;

    let error = activate_via(
        &FaultConnector::new(Fault::InternalWithoutStoring),
        &scene.address,
        &scene.first.seed,
        &recovered_path(&scene.directory),
    )
    .await
    .err()
    .unwrap();

    // The device cannot tell this refusal from the one above, so it keeps the
    // profile; finishing or giving it up is a gated operation.
    assert!(matches!(
        error,
        RecoveryError::Sdk(SdkError::Transport(TransportError::DirectoryRefused {
            code: ErrorCode::Internal,
            ..
        }))
    ));
    assert!(recovered_path(&scene.directory).exists());
    assert_eq!(
        served_list(&scene.address, &scene.first.seed)
            .await
            .version(),
        1
    );
}

/// The race of two activations on one path, in a module of its own so the
/// `argon2-heavy` filter of `.config/nextest.toml` names it by its prefix: it
/// stays at the product cost (R-REAL 6).
mod race {
    use super::*;

    /// The environment of every profile of the race: the product cost, without a
    /// key store.
    fn environment() -> ProfileEnvironment {
        ProfileEnvironment::for_open().without_key_store()
    }

    /// A smoke test of the whole flow under a real race. Which branch refuses the loser depends on
    /// the timing of the two Argon2id runs, so this test is not the evidence for any single rule:
    /// the refusal of an existing profile is
    /// `creating_a_profile_where_one_exists_is_refused_and_leaves_it_whole`
    /// (`profile/tests/device_id.rs`), the lost race for the key file is
    /// `a_creator_that_loses_the_race_for_the_key_file_is_told_the_profile_exists_and_makes_no_database`,
    /// and the exclusive create itself is `key_files/create_race_tests.rs` of `pigeon-platform`.
    /// Its race window is the length of the Argon2id runs, so every profile of it stays at the
    /// product cost (R-REAL 6).
    #[test]
    fn two_activations_on_one_path_leave_one_profile_and_the_loser_removes_nothing() {
        let (_node, address) = NodeProcess::busy_identities();
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let first = runtime.block_on(first_device_in(&address, environment()));
        let directory = tempfile::tempdir().unwrap();
        let path = recovered_path(&directory);
        let barrier = std::sync::Barrier::new(2);

        let outcomes: Vec<Result<pigeon_sdk::Recovered, RecoveryError>> =
            std::thread::scope(|scope| {
                let callers: Vec<_> = (0..2)
                    .map(|_| {
                        scope.spawn(|| {
                            let runtime = tokio::runtime::Runtime::new().unwrap();
                            let candidate = runtime
                                .block_on(begin_recovery_in(
                                    &crate::support::connector(),
                                    &address,
                                    &first.seed,
                                    environment(),
                                ))
                                .unwrap();
                            barrier.wait();
                            runtime.block_on(candidate.activate(
                                &crate::support::connector(),
                                &path,
                                PASSWORD.as_bytes(),
                                PREKEYS,
                                &SystemClock,
                            ))
                        })
                    })
                    .collect();
                callers.into_iter().map(|c| c.join().unwrap()).collect()
            });

        // Of the two, one holds the profile it made; the other was refused before
        // it held any handle, so it could not remove the winner's files.
        let winners = outcomes.iter().filter(|outcome| outcome.is_ok()).count();
        let refused = outcomes
            .iter()
            .filter(|outcome| {
                // Late enough, the winner already holds the profile open and the
                // single-open lock refuses the loser first.
                matches!(
                    outcome,
                    Err(RecoveryError::Profile(
                        ProfileError::AlreadyExists | ProfileError::AlreadyOpen
                    ))
                )
            })
            .count();
        assert_eq!((winners, refused), (1, 1));
        assert!(path.exists());
        // The winner's handle is closed before the profile is opened again.
        drop(outcomes);
        let reopened = Profile::open_or_create_as_device_in(
            &path,
            PASSWORD.as_bytes(),
            first.seed.as_bytes(),
            sdk_device(id(2)),
            &environment(),
        )
        .unwrap();
        assert_eq!(reopened.device_id(), sdk_device(id(2)));
        assert_eq!(
            runtime.block_on(served_ids(&address, &first.seed)),
            vec![1, 2]
        );
    }
}

/// The state after a lost list answer, and the key and id it listed: the
/// served list, the key of the profile (id 2) and the first device's key.
async fn lost_answer_state(
    address: &str,
    first: &FirstDevice,
    directory: &tempfile::TempDir,
) -> (VerifiedDeviceList, DeviceAuthPublicKey, DeviceAuthPublicKey) {
    recovery_whose_list_answer_was_lost(address, first, directory).await;
    let served = served_list(address, &first.seed).await;
    let own_key = served.devices().active_key(id(2)).unwrap();
    let first_key = served.devices().active_key(id(1)).unwrap();
    (served, own_key, first_key)
}

/// Publishes v3 that joins the served list with a list that gives `sibling`
/// the id of the profile, and resumes: nothing may be sent.
async fn assert_sibling_under_the_same_id_is_not_confirmed(sibling_is_smaller: bool) {
    let scene = RecoveryScene::start().await;
    let (served, own_key, first_key) =
        lost_answer_state(&scene.address, &scene.first, &scene.directory).await;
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
    // The larger key is the active holder; the smaller one is on standby.
    assert_eq!(both.active_key(id(2)) == Some(own_key), sibling_is_smaller);
    publish_list(&scene.address, &scene.first.seed, 3, &both).await;
    let connector = FaultConnector::new(Fault::Forward);

    let outcome = resume_via(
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

#[tokio::test]
async fn a_smaller_key_on_standby_under_the_id_of_the_profile_is_not_confirmed() {
    assert_sibling_under_the_same_id_is_not_confirmed(true).await;
}

#[tokio::test]
async fn a_larger_key_that_holds_the_id_of_the_profile_is_not_confirmed() {
    assert_sibling_under_the_same_id_is_not_confirmed(false).await;
}

#[tokio::test]
async fn a_list_that_revokes_the_key_of_the_profile_is_not_confirmed() {
    let scene = RecoveryScene::start().await;
    let (served, own_key, _) =
        lost_answer_state(&scene.address, &scene.first, &scene.directory).await;
    let mut revoking = served.devices().clone();
    revoking.revoke(&own_key).unwrap();
    publish_list(&scene.address, &scene.first.seed, 3, &revoking).await;
    let connector = FaultConnector::new(Fault::Forward);

    let outcome = resume_via(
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
