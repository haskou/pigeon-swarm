// SPDX-License-Identifier: AGPL-3.0-only
//! A recovery whose device another device of the account removed before its bundle and its one-time
//! prekeys were known to be published (ADR 0025 section 9.9, recovery from the seed, point 6): the
//! `sdk` against real `pigeon-node` binaries. The first device removes the second one the way a
//! user does it, so the list that proves the removal is the one a real device signs. Which lists
//! are no proof is told in `recovery/tests/removed_device.rs` of `pigeon-sdk`.

use pigeon_sdk::{
    DeviceIdentity,
    profile::ProfileRemoved,
    recovery::{Finish, GateResult, RecoveryCandidate},
};

use super::{
    resume::{recovery_whose_list_answer_was_lost, resume_via},
    resume_publication::{relay_account, resume_over, stopped_by},
    scene::FIRST_PROFILE_FILE,
    *,
};

/// The key the served list holds for the device of the recovery.
async fn second_key(address: &str, first: &FirstDevice) -> DeviceAuthPublicKey {
    served_list(address, &first.seed)
        .await
        .devices()
        .active_key(id(2))
        .unwrap()
}

/// The first device of the account removes `key`, as the user does it there: its profile in
/// `folder` is opened again after `identity`, which made it, is closed.
async fn remove_from_the_first_device(
    address: &str,
    identity: DeviceIdentity,
    folder: &tempfile::TempDir,
    key: &DeviceAuthPublicKey,
) {
    drop(identity);
    let first = Profile::open_existing_in(
        &folder.path().join(FIRST_PROFILE_FILE),
        PASSWORD.as_bytes(),
        &support::test_cost_environment(),
    )
    .unwrap();
    let authorization = first.authorize(PASSWORD.as_bytes()).unwrap();
    let reach = first
        .revoke_device_in_networks(
            authorization,
            &support::connector(),
            &support::public_node(address),
            &sdk_key(key),
        )
        .await
        .unwrap();
    assert!(reach.revoked.published);
}

/// The listing of the recovery is confirmed and its keys were never signed: the answer to its list
/// was lost, and the connection of the resume failed.
async fn listed_with_no_keys_sent(scene: &RecoveryScene) {
    recovery_whose_list_answer_was_lost(&scene.address, &scene.first, &scene.directory).await;
    let unreachable = resume_via(
        &FaultConnector::new(Fault::RefuseConnection),
        &scene.address,
        &scene.first.seed,
        &recovered_path(&scene.directory),
    )
    .await
    .err()
    .unwrap();
    assert!(
        matches!(
            unreachable,
            RecoveryError::Sdk(SdkError::Transport(TransportError::Connect(_)))
        ),
        "{unreachable}"
    );
}

async fn found_at(address: &str, seed: &str) -> RecoveryCandidate {
    begin_recovery_in(
        &crate::support::connector(),
        address,
        seed,
        support::test_cost_environment(),
    )
    .await
    .unwrap()
}

/// The preview and the deletion with candidates found at `address`: nothing of the profile stays
/// but its empty lock file.
async fn delete_at(address: &str, seed: &str, directory: &tempfile::TempDir) {
    let path = recovered_path(directory);
    let preview = found_at(address, seed)
        .await
        .preview_removed_device(&path, PASSWORD.as_bytes())
        .unwrap();
    assert_eq!(preview.device_id(), sdk_device(id(2)));

    let removed = found_at(address, seed)
        .await
        .delete_removed_device_profile(
            &path,
            PASSWORD.as_bytes(),
            GateResult::PasswordVerified,
            preview,
        )
        .unwrap();

    assert_eq!(removed, ProfileRemoved::Complete);
    let left: Vec<(String, u64)> = std::fs::read_dir(directory.path())
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            let name = entry.file_name().to_string_lossy().into_owned();
            (name, entry.metadata().unwrap().len())
        })
        .collect();
    assert_eq!(left, [("recovered.db.lock".to_owned(), 0)]);
}

#[tokio::test]
async fn a_restore_whose_device_was_removed_before_its_keys_went_out_is_deleted() {
    let scene = RecoveryScene::start().await;
    listed_with_no_keys_sent(&scene).await;
    let key = second_key(&scene.address, &scene.first).await;
    remove_from_the_first_device(
        &scene.address,
        scene.first.identity,
        &scene.first.directory,
        &key,
    )
    .await;
    let connector = FaultConnector::new(Fault::Forward);

    let resumed = resume_via(
        &connector,
        &scene.address,
        &scene.first.seed,
        &recovered_path(&scene.directory),
    )
    .await
    .err()
    .unwrap();

    assert!(matches!(resumed, RecoveryError::DeviceRemoved), "{resumed}");
    assert_eq!(connector.requests_sent(), 0);
    delete_at(&scene.address, &scene.first.seed, &scene.directory).await;
}

/// The two gated operations of an unconfirmed listing are no way out of this state, and they
/// change nothing.
#[tokio::test]
async fn finishing_and_giving_up_do_not_apply_to_a_removed_device_whose_listing_was_confirmed() {
    let scene = RecoveryScene::start().await;
    listed_with_no_keys_sent(&scene).await;
    let key = second_key(&scene.address, &scene.first).await;
    remove_from_the_first_device(
        &scene.address,
        scene.first.identity,
        &scene.first.directory,
        &key,
    )
    .await;
    let path = recovered_path(&scene.directory);

    let finished = found_at(&scene.address, &scene.first.seed)
        .await
        .finish(
            &crate::support::connector(),
            &path,
            PASSWORD.as_bytes(),
            GateResult::PasswordVerified,
            PREKEYS,
            &SystemClock,
        )
        .await
        .map(|finish| matches!(finish, Finish::Recovered(_)));
    let given_up = found_at(&scene.address, &scene.first.seed)
        .await
        .give_up(
            &crate::support::connector(),
            &path,
            PASSWORD.as_bytes(),
            GateResult::PasswordVerified,
        )
        .await;

    assert!(
        matches!(finished, Err(RecoveryError::ListingAlreadyConfirmed)),
        "{finished:?}"
    );
    assert!(
        matches!(given_up, Err(RecoveryError::ListingAlreadyConfirmed)),
        "{given_up:?}"
    );
    assert!(path.exists());
}

#[tokio::test]
async fn a_restore_with_a_kept_publication_is_deleted_at_any_node_that_shows_the_removal() {
    for the_first_node_is_down in [false, true] {
        let (node, address) = NodeProcess::busy_identities();
        let (_other_node, other_address) = NodeProcess::busy_identities();
        let first = first_device(&address).await;
        let directory = tempfile::tempdir().unwrap();
        stopped_by(Fault::LoseBatchAnswer, &address, &first, &directory).await;
        let key = second_key(&address, &first).await;
        remove_from_the_first_device(&address, first.identity, &first.directory, &key).await;
        relay_account(&address, &other_address, &first.seed).await;
        let asked = if the_first_node_is_down {
            drop(node);
            &other_address
        } else {
            &address
        };
        let connector = FaultConnector::new(Fault::Forward);

        let resumed = resume_over(&connector, asked, &first.seed, &recovered_path(&directory))
            .await
            .err()
            .unwrap();

        assert!(
            matches!(resumed, RecoveryError::DeviceRemoved),
            "{the_first_node_is_down}: {resumed}"
        );
        assert_eq!(connector.requests_sent(), 0, "{the_first_node_is_down}");
        delete_at(asked, &first.seed, &directory).await;
    }
}

#[tokio::test]
async fn after_the_deletion_a_recovery_on_the_same_path_lists_a_new_device_with_a_fresh_key() {
    let scene = RecoveryScene::start().await;
    listed_with_no_keys_sent(&scene).await;
    let removed_key = second_key(&scene.address, &scene.first).await;
    remove_from_the_first_device(
        &scene.address,
        scene.first.identity,
        &scene.first.directory,
        &removed_key,
    )
    .await;
    delete_at(&scene.address, &scene.first.seed, &scene.directory).await;

    let recovered = activate(
        &scene.address,
        &scene.first.seed,
        &recovered_path(&scene.directory),
    )
    .await
    .unwrap();

    assert_eq!(recovered.published.one_time_prekeys_stored, 5);
    let served = served_list(&scene.address, &scene.first.seed).await;
    let active = served.devices().active();
    assert_eq!(active.len(), 2, "the first device and the new one");
    let (new_id, new_key) = active
        .into_iter()
        .find(|(device, _)| *device != id(1))
        .unwrap();
    assert_ne!(new_key, removed_key);
    assert!(matches!(
        served.devices().status(&removed_key),
        Some(DeviceStatus::Revoked(_))
    ));
    let account_id = account_of(&scene.first.seed).account_id().unwrap();
    let resolved = resolved_device(&scene.address, &account_id, new_id).await;
    assert_eq!(resolved.device().device_id(), new_id);
}
