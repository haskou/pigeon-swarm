// SPDX-License-Identifier: AGPL-3.0-only
//! Finishing and giving up a recovery whose listing is unconfirmed, on the real
//! wire (ADR 0025 2.8.4, the recovery paragraph, points 1 to 3): the `sdk`
//! against the real `pigeon-node` binary. The profiles, the records, the
//! signatures and the node's checks are the real ones; the faults of
//! `FaultConnector` only stop a request or its answer, as a network does.

use pigeon_sdk::recovery::{Finish, GateResult, Removal};

use super::*;

/// Runs the finishing of the recovery of `seed` over `connector`, with a gate
/// that was passed.
async fn finish_via<C: DirectoryConnector>(
    connector: &C,
    address: &str,
    seed: &str,
    path: &Path,
) -> Result<Finish, RecoveryError> {
    finish_gated(connector, address, seed, path, GateResult::PasswordVerified).await
}

async fn finish_gated<C: DirectoryConnector>(
    connector: &C,
    address: &str,
    seed: &str,
    path: &Path,
    gate: GateResult,
) -> Result<Finish, RecoveryError> {
    let candidate = begin_recovery_in(
        &Libp2pConnector,
        address,
        seed,
        support::test_cost_environment(),
    )
    .await?;
    candidate
        .finish(
            connector,
            path,
            PASSWORD.as_bytes(),
            gate,
            PREKEYS,
            &SystemClock,
        )
        .await
}

async fn give_up_via<C: DirectoryConnector>(
    connector: &C,
    address: &str,
    seed: &str,
    path: &Path,
    gate: GateResult,
) -> Result<Removal, RecoveryError> {
    let candidate = begin_recovery_in(
        &Libp2pConnector,
        address,
        seed,
        support::test_cost_environment(),
    )
    .await?;
    candidate
        .give_up(connector, path, PASSWORD.as_bytes(), gate)
        .await
}

/// A recovery whose `DeviceList` the node took and whose answer was lost.
async fn lost_answer(address: &str, first: &FirstDevice, directory: &tempfile::TempDir) {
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
    assert_profile_is_kept_unconfirmed(directory, &first.seed, id(2));
}

/// A recovery whose `DeviceList` the node refused as `INTERNAL` without storing
/// it: the profile holds a kept v2 and the node holds v1.
async fn list_never_stored(address: &str, first: &FirstDevice, directory: &tempfile::TempDir) {
    activate_via(
        &FaultConnector::new(Fault::InternalWithoutStoring),
        address,
        &first.seed,
        &recovered_path(directory),
    )
    .await
    .err()
    .unwrap();
    assert_profile_is_kept_unconfirmed(directory, &first.seed, id(2));
    assert_eq!(served_list(address, &first.seed).await.version(), 1);
}

fn assert_recovered(finished: Finish) -> Box<pigeon_sdk::Recovered> {
    match finished {
        Finish::Recovered(recovered) => recovered,
        Finish::Removed(_) => panic!("the recovery was removed instead of finished"),
    }
}

#[tokio::test]
async fn the_next_start_confirms_a_list_the_node_took_and_goes_on_with_the_bundle() {
    let scene = RecoveryScene::start().await;
    lost_answer(&scene.address, &scene.first, &scene.directory).await;
    let connector = FaultConnector::new(Fault::Forward);

    let finished = finish_via(
        &connector,
        &scene.address,
        &scene.first.seed,
        &recovered_path(&scene.directory),
    )
    .await
    .unwrap();

    let recovered = assert_recovered(finished);
    assert_eq!(
        connector.list_publishes.load(Ordering::SeqCst),
        0,
        "case 4 signs nothing"
    );
    assert_eq!(recovered.device_list_version, 2);
    assert_eq!(recovered.published.one_time_prekeys_stored, 5);
    assert_eq!(
        served_list(&scene.address, &scene.first.seed)
            .await
            .version(),
        2
    );
    // The profile is a usable identity now: the mark is cleared.
    drop(recovered);
    let reopened = Profile::open_or_create_as_device_in(
        &recovered_path(&scene.directory),
        PASSWORD.as_bytes(),
        scene.first.seed.as_bytes(),
        id(2),
        &support::test_cost_environment(),
    )
    .unwrap();
    assert_eq!(reopened.device_id(), id(2));
}

#[tokio::test]
async fn a_list_the_node_never_stored_is_listed_again_above_the_kept_version() {
    let scene = RecoveryScene::start().await;
    list_never_stored(&scene.address, &scene.first, &scene.directory).await;
    let connector = FaultConnector::new(Fault::Forward);

    let finished = finish_via(
        &connector,
        &scene.address,
        &scene.first.seed,
        &recovered_path(&scene.directory),
    )
    .await
    .unwrap();

    let recovered = assert_recovered(finished);
    assert_eq!(connector.list_publishes.load(Ordering::SeqCst), 1);
    // The node held v1 and the profile kept v2: the new list is v3, never a
    // second signature of v2 (a fork).
    assert_eq!(recovered.device_list_version, 3);
    let list = served_list(&scene.address, &scene.first.seed).await;
    assert_eq!(list.version(), 3);
    assert!(list.devices().active_key(id(2)).is_some());
    assert_eq!(recovered.published.one_time_prekeys_stored, 5);
}

#[tokio::test]
async fn a_next_start_whose_id_another_key_took_revokes_the_key_above_the_kept_version_and_only_then_removes_the_profile()
 {
    let scene = RecoveryScene::start().await;
    let candidate = begin_recovery_in(
        &Libp2pConnector,
        &scene.address,
        &scene.first.seed,
        support::test_cost_environment(),
    )
    .await
    .unwrap();
    // A sibling takes id 2 at v2 before this recovery publishes: its v2 is
    // `STALE`, the served list holds the id, and the recovery ends with the
    // kept v2 (which lists its key under id 2) in the profile.
    let first_key = scene
        .first
        .identity
        .published_records()
        .unwrap()
        .unwrap()
        .device_list()
        .devices()
        .active_key(id(1))
        .unwrap();
    let sibling = sibling_key();
    let mut sibling_list = DeviceSet::new();
    sibling_list.add(id(1), first_key).unwrap();
    sibling_list.add(id(2), sibling).unwrap();
    publish_list(&scene.address, &scene.first.seed, 2, &sibling_list).await;
    let error = candidate
        .activate(
            &Libp2pConnector,
            &recovered_path(&scene.directory),
            PASSWORD.as_bytes(),
            PREKEYS,
            &SystemClock,
        )
        .await
        .err()
        .unwrap();
    assert!(matches!(error, RecoveryError::DeviceIdTaken));
    assert_profile_is_kept_unconfirmed(&scene.directory, &scene.first.seed, id(2));
    let connector = FaultConnector::new(Fault::Forward);

    let finished = finish_via(
        &connector,
        &scene.address,
        &scene.first.seed,
        &recovered_path(&scene.directory),
    )
    .await
    .unwrap();

    assert!(matches!(finished, Finish::Removed(Removal::KeyRevoked)));
    assert_eq!(connector.list_publishes.load(Ordering::SeqCst), 1);
    let list = served_list(&scene.address, &scene.first.seed).await;
    assert_eq!(list.version(), 3, "above the kept v2 and the fetched v2");
    assert_eq!(list.devices().active_key(id(2)), Some(sibling));
    assert_eq!(
        list.devices().revoked().len(),
        1,
        "only the key of the profile"
    );
    assert_no_profile_at(&scene.directory);
}

#[tokio::test]
async fn a_served_list_that_already_revokes_the_key_removes_the_profile_without_a_signature() {
    let scene = RecoveryScene::start().await;
    lost_answer(&scene.address, &scene.first, &scene.directory).await;
    let served = served_list(&scene.address, &scene.first.seed).await;
    let own_key = served.devices().active_key(id(2)).unwrap();
    let mut revoking = served.devices().clone();
    revoking.revoke(&own_key).unwrap();
    publish_list(&scene.address, &scene.first.seed, 3, &revoking).await;
    let connector = FaultConnector::new(Fault::Forward);

    let finished = finish_via(
        &connector,
        &scene.address,
        &scene.first.seed,
        &recovered_path(&scene.directory),
    )
    .await
    .unwrap();

    assert!(matches!(finished, Finish::Removed(Removal::KeyRevoked)));
    assert_eq!(connector.list_publishes.load(Ordering::SeqCst), 0);
    assert_no_profile_at(&scene.directory);
}

#[tokio::test]
async fn a_giving_up_whose_publication_fails_keeps_the_profile_until_a_served_list_revokes_the_key()
{
    let scene = RecoveryScene::start().await;
    lost_answer(&scene.address, &scene.first, &scene.directory).await;

    // The revoking list is signed and kept, and the node refuses it.
    let failed = give_up_via(
        &FaultConnector::new(Fault::InternalWithoutStoring),
        &scene.address,
        &scene.first.seed,
        &recovered_path(&scene.directory),
        GateResult::PasswordVerified,
    )
    .await
    .err()
    .unwrap();

    assert!(matches!(
        failed,
        RecoveryError::Sdk(SdkError::Transport(TransportError::DirectoryRefused {
            code: ErrorCode::Internal,
            ..
        }))
    ));
    assert_profile_is_kept_unconfirmed(&scene.directory, &scene.first.seed, id(2));
    assert_eq!(
        served_list(&scene.address, &scene.first.seed)
            .await
            .version(),
        2,
        "the node still lists the key"
    );
    // The next start is case 2: only the kept list revokes the key. The list
    // that follows is above the kept v3, and the profile goes after a served
    // list shows the key revoked.
    let connector = FaultConnector::new(Fault::Forward);
    let finished = finish_via(
        &connector,
        &scene.address,
        &scene.first.seed,
        &recovered_path(&scene.directory),
    )
    .await
    .unwrap();

    assert!(matches!(finished, Finish::Removed(Removal::KeyRevoked)));
    assert_eq!(connector.list_publishes.load(Ordering::SeqCst), 1);
    let list = served_list(&scene.address, &scene.first.seed).await;
    assert_eq!(list.version(), 4, "above the kept v3");
    assert!(list.devices().active_key(id(2)).is_none());
    assert_no_profile_at(&scene.directory);
}

#[tokio::test]
async fn giving_up_revokes_the_key_through_a_list_and_removes_the_profile_after_the_node_serves_it()
{
    let scene = RecoveryScene::start().await;
    lost_answer(&scene.address, &scene.first, &scene.directory).await;
    let connector = FaultConnector::new(Fault::Forward);

    let removal = give_up_via(
        &connector,
        &scene.address,
        &scene.first.seed,
        &recovered_path(&scene.directory),
        GateResult::PresenceConfirmed,
    )
    .await
    .unwrap();

    assert_eq!(removal, Removal::KeyRevoked);
    assert_eq!(connector.list_publishes.load(Ordering::SeqCst), 1);
    let list = served_list(&scene.address, &scene.first.seed).await;
    assert_eq!(list.version(), 3);
    assert!(
        list.devices().active_key(id(1)).is_some(),
        "the first device stays"
    );
    assert!(list.devices().active_key(id(2)).is_none());
    assert_no_profile_at(&scene.directory);
}

#[tokio::test]
async fn a_stale_round_whose_served_list_adds_another_key_under_the_id_signs_a_list_that_revokes_the_key()
 {
    let scene = RecoveryScene::start().await;
    list_never_stored(&scene.address, &scene.first, &scene.directory).await;
    // The first list of the finishing (case 5) is `STALE`: the node then serves
    // v4 of a sibling that took id 2.
    let first_key = scene
        .first
        .identity
        .published_records()
        .unwrap()
        .unwrap()
        .device_list()
        .devices()
        .active_key(id(1))
        .unwrap();
    let sibling = sibling_key();
    let mut sibling_devices = DeviceSet::new();
    sibling_devices.add(id(1), first_key).unwrap();
    sibling_devices.add(id(2), sibling).unwrap();
    let account = account_of(&scene.first.seed);
    let sibling_v4 = crate::support::signed_device_list(&account, 4, &sibling_devices);
    let connector = FaultConnector::new(Fault::StaleServingThenForward(vec![(4, sibling_v4)]));

    let finished = finish_via(
        &connector,
        &scene.address,
        &scene.first.seed,
        &recovered_path(&scene.directory),
    )
    .await
    .unwrap();

    assert!(matches!(finished, Finish::Removed(Removal::KeyRevoked)));
    assert_eq!(connector.stale_answers.load(Ordering::SeqCst), 1);
    assert_eq!(connector.list_publishes.load(Ordering::SeqCst), 2);
    let list = served_list(&scene.address, &scene.first.seed).await;
    assert_eq!(list.version(), 5, "above the sibling's v4 and the kept v3");
    assert_eq!(list.devices().active_key(id(2)), Some(sibling));
    assert_no_profile_at(&scene.directory);
}

#[tokio::test]
async fn a_next_start_whose_node_serves_no_list_keeps_the_profile_and_signs_nothing() {
    let scene = RecoveryScene::start().await;
    lost_answer(&scene.address, &scene.first, &scene.directory).await;
    let connector = FaultConnector::new(Fault::NoListServed);

    let error = finish_via(
        &connector,
        &scene.address,
        &scene.first.seed,
        &recovered_path(&scene.directory),
    )
    .await
    .err()
    .unwrap();

    assert!(matches!(error, RecoveryError::DeviceListMissing));
    assert_eq!(connector.list_publishes.load(Ordering::SeqCst), 0);
    assert_profile_is_kept_unconfirmed(&scene.directory, &scene.first.seed, id(2));
}

#[tokio::test]
async fn the_finishing_and_the_giving_up_sign_and_send_nothing_without_the_gate() {
    let scene = RecoveryScene::start().await;
    lost_answer(&scene.address, &scene.first, &scene.directory).await;
    let connector = FaultConnector::new(Fault::Forward);

    let finishing = finish_gated(
        &connector,
        &scene.address,
        &scene.first.seed,
        &recovered_path(&scene.directory),
        GateResult::Refused,
    )
    .await
    .err()
    .unwrap();
    let giving_up = give_up_via(
        &connector,
        &scene.address,
        &scene.first.seed,
        &recovered_path(&scene.directory),
        GateResult::Refused,
    )
    .await
    .err()
    .unwrap();

    assert!(matches!(finishing, RecoveryError::GateRefused));
    assert!(matches!(giving_up, RecoveryError::GateRefused));
    assert_eq!(connector.requests_sent(), 0);
    assert_profile_is_kept_unconfirmed(&scene.directory, &scene.first.seed, id(2));
    assert_eq!(
        served_list(&scene.address, &scene.first.seed)
            .await
            .version(),
        2
    );
}

#[tokio::test]
async fn a_profile_that_kept_no_list_and_was_not_made_by_a_recovery_is_not_removed() {
    // The profile of a linked new device, or of a first device, also holds no
    // list of its own for a while, and its key may be listed already. Only the
    // record that a recovery made the profile lets the operations remove it
    // (the removal itself is proven in `src/recovery/tests/leftover.rs`).
    let scene = RecoveryScene::start().await;
    for giving_up in [false, true] {
        let directory = tempfile::tempdir().unwrap();
        drop(
            Profile::open_or_create_as_device_in(
                &recovered_path(&directory),
                PASSWORD.as_bytes(),
                scene.first.seed.as_bytes(),
                id(2),
                &support::test_cost_environment(),
            )
            .unwrap(),
        );
        let connector = FaultConnector::new(Fault::Forward);

        let error = if giving_up {
            give_up_via(
                &connector,
                &scene.address,
                &scene.first.seed,
                &recovered_path(&directory),
                GateResult::PasswordVerified,
            )
            .await
            .err()
            .unwrap()
        } else {
            finish_via(
                &connector,
                &scene.address,
                &scene.first.seed,
                &recovered_path(&directory),
            )
            .await
            .err()
            .unwrap()
        };

        assert!(matches!(error, RecoveryError::NotARecoveryLeftover));
        assert_eq!(
            connector.requests_sent(),
            0,
            "nothing was asked of the node"
        );
        assert!(recovered_path(&directory).exists());
        assert_eq!(
            served_list(&scene.address, &scene.first.seed)
                .await
                .version(),
            1
        );
    }
}

#[tokio::test]
async fn the_finishing_and_the_giving_up_unlock_the_profile_with_the_password_whatever_the_gate_says()
 {
    let scene = RecoveryScene::start().await;
    lost_answer(&scene.address, &scene.first, &scene.directory).await;
    let connector = FaultConnector::new(Fault::Forward);
    let candidate = begin_recovery_in(
        &Libp2pConnector,
        &scene.address,
        &scene.first.seed,
        support::test_cost_environment(),
    )
    .await
    .unwrap();
    let finishing = candidate
        .finish(
            &connector,
            &recovered_path(&scene.directory),
            b"not the password",
            GateResult::PasswordVerified,
            PREKEYS,
            &SystemClock,
        )
        .await
        .err()
        .unwrap();
    let candidate = begin_recovery_in(
        &Libp2pConnector,
        &scene.address,
        &scene.first.seed,
        support::test_cost_environment(),
    )
    .await
    .unwrap();
    let giving_up = candidate
        .give_up(
            &connector,
            &recovered_path(&scene.directory),
            b"not the password",
            GateResult::PresenceConfirmed,
        )
        .await
        .err()
        .unwrap();

    for error in [finishing, giving_up] {
        assert!(matches!(
            error,
            RecoveryError::Profile(ProfileError::Protection(_))
        ));
    }
    assert_eq!(connector.requests_sent(), 0, "nothing was signed or sent");
    assert_profile_is_kept_unconfirmed(&scene.directory, &scene.first.seed, id(2));
    assert_eq!(
        served_list(&scene.address, &scene.first.seed)
            .await
            .version(),
        2
    );
}

#[tokio::test]
async fn a_profile_whose_listing_is_confirmed_is_not_finished_or_given_up() {
    let scene = RecoveryScene::start().await;
    activate(
        &scene.address,
        &scene.first.seed,
        &recovered_path(&scene.directory),
    )
    .await
    .unwrap();
    let connector = FaultConnector::new(Fault::Forward);

    let error = finish_via(
        &connector,
        &scene.address,
        &scene.first.seed,
        &recovered_path(&scene.directory),
    )
    .await
    .err()
    .unwrap();

    assert!(matches!(error, RecoveryError::ListingAlreadyConfirmed));
    assert_eq!(connector.list_publishes.load(Ordering::SeqCst), 0);
    assert!(recovered_path(&scene.directory).exists());
}

#[tokio::test]
async fn the_resume_confirms_the_listing_of_a_marked_profile_on_the_list_the_node_serves() {
    let scene = RecoveryScene::start().await;
    lost_answer(&scene.address, &scene.first, &scene.directory).await;

    let recovered = super::resume::resume_via(
        &Libp2pConnector,
        &scene.address,
        &scene.first.seed,
        &recovered_path(&scene.directory),
    )
    .await
    .unwrap();

    drop(recovered);
    // The mark is cleared: the profile opens as an identity.
    Profile::open_or_create_as_device_in(
        &recovered_path(&scene.directory),
        PASSWORD.as_bytes(),
        scene.first.seed.as_bytes(),
        id(2),
        &support::test_cost_environment(),
    )
    .unwrap();
}

#[tokio::test]
async fn the_resume_cannot_undo_a_giving_up_whose_revoking_list_never_reached_the_node() {
    let scene = RecoveryScene::start().await;
    lost_answer(&scene.address, &scene.first, &scene.directory).await;
    // The revoking list v3 is signed and kept, and the node refuses it: the
    // node still serves v2, which lists the key alone.
    give_up_via(
        &FaultConnector::new(Fault::InternalWithoutStoring),
        &scene.address,
        &scene.first.seed,
        &recovered_path(&scene.directory),
        GateResult::PasswordVerified,
    )
    .await
    .err()
    .unwrap();
    assert_eq!(
        served_list(&scene.address, &scene.first.seed)
            .await
            .version(),
        2
    );

    let error = super::resume::resume_via(
        &Libp2pConnector,
        &scene.address,
        &scene.first.seed,
        &recovered_path(&scene.directory),
    )
    .await
    .err()
    .unwrap();

    assert!(matches!(error, RecoveryError::ListingNotConfirmed));
    // The mark stays and the kept list is still the revoking one, so the next
    // start finishes the giving up (case 2).
    assert_profile_is_kept_unconfirmed(&scene.directory, &scene.first.seed, id(2));
    let connector = FaultConnector::new(Fault::Forward);
    let finished = finish_via(
        &connector,
        &scene.address,
        &scene.first.seed,
        &recovered_path(&scene.directory),
    )
    .await
    .unwrap();
    assert!(matches!(finished, Finish::Removed(Removal::KeyRevoked)));
    assert_no_profile_at(&scene.directory);
}
