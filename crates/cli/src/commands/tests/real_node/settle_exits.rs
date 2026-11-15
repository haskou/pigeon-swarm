// SPDX-License-Identifier: AGPL-3.0-only
//! `recover --give-up` through the CLI, against a real `pigeon-node` (card
//! PS-1245, rows 3 and 4 of the gate mutant campaign of PS-1159): the giving up
//! of an unconfirmed recovery leftover, and of a profile whose publication is
//! stuck, which loses data and so needs `--accept-data-loss`. Seeds, keys,
//! lists, signatures and profiles are real; every state is made with public
//! calls of the `sdk` against the node.

use std::path::{Path, PathBuf};

use pigeon_platform::clock::SystemClock;
use pigeon_sdk::{
    Libp2pConnector, begin_recovery, directory::DirectoryClient, port::DirectoryConnector,
};

use super::*;
use crate::notice_support::observe_served_list;

/// The profile files of `from` (the database and its key file), copied to a
/// folder of their own: a restored backup, a second holder of the same key.
fn backup_of(from: &Path) -> (tempfile::TempDir, PathBuf) {
    let folder = tempfile::tempdir().unwrap();
    let name = from.file_name().unwrap();
    for entry in std::fs::read_dir(from.parent().unwrap()).unwrap() {
        let entry = entry.unwrap();
        let target = folder.path().join(entry.file_name());
        crate::test_files::write(&target, std::fs::read(entry.path()).unwrap()).unwrap();
        crate::test_files::set_permissions(&target, entry.metadata().unwrap().permissions())
            .unwrap();
    }
    let copy = folder.path().join(name);
    (folder, copy)
}

/// The files of the profile in `directory`: the database and its key file,
/// not the lock file that stays behind.
fn profile_files_in(directory: &tempfile::TempDir) -> Vec<String> {
    let mut files = files_in(directory);
    files.retain(|name| {
        Path::new(name)
            .extension()
            .is_none_or(|extension| !extension.eq_ignore_ascii_case("lock"))
    });
    files
}

/// A profile that a recovery left unconfirmed: another recovery of the account
/// took the device id this one had chosen from the same list, so the node
/// refused it after the list was kept. The profile stays on disk.
fn unconfirmed_leftover(account: &OneDevice, profile: &Path) {
    let other = tempfile::tempdir().unwrap();
    let error = run(async {
        let late = begin_recovery(&Libp2pConnector, &account.address, &account.seed)
            .await
            .unwrap();
        let first = begin_recovery(&Libp2pConnector, &account.address, &account.seed)
            .await
            .unwrap();
        drop(
            first
                .activate(
                    &Libp2pConnector,
                    &other.path().join("first.db"),
                    NEW_PASSWORD,
                    2,
                    &SystemClock,
                )
                .await
                .unwrap(),
        );
        late.activate(&Libp2pConnector, profile, NEW_PASSWORD, 2, &SystemClock)
            .await
            .err()
            .unwrap()
    });
    assert!(matches!(error, RecoveryError::DeviceIdTaken), "{error}");
    assert!(profile.exists(), "the refused recovery keeps its profile");
}

/// A profile whose publication is stuck: its listing is confirmed and its bundle
/// is kept, and the node refuses the bundle because a restored copy of the key
/// revoked it. Returns the folder of the profile and its path.
fn stuck_profile(account: &OneDevice) -> (tempfile::TempDir, PathBuf) {
    let directory = tempfile::tempdir().unwrap();
    let profile = directory.path().join("phone.db");
    let stopped = recovery_that_stopped_at_the_bundle_step(account, &profile);
    assert!(
        matches!(stopped, CommandError::UnconfirmedProfile { .. }),
        "{stopped}"
    );
    let (_backup, copy) = backup_of(&profile);
    run(async {
        let candidate = begin_recovery(&Libp2pConnector, &account.address, &account.seed)
            .await
            .unwrap();
        let restored = Profile::open(&copy, NEW_PASSWORD).unwrap();
        let authorization = restored.authorize(NEW_PASSWORD).unwrap();
        let mut node = DirectoryClient::new(
            Libp2pConnector
                .connect_directory(&account.address)
                .await
                .unwrap(),
        );
        restored
            .publish_own_key_revocation(authorization, &mut node)
            .await
            .unwrap();
        drop(restored);
        let refused = candidate
            .resume(&Libp2pConnector, &profile, NEW_PASSWORD, 2, &SystemClock)
            .await
            .err()
            .unwrap();
        assert!(matches!(refused, RecoveryError::Sdk(_)), "{refused}");
    });
    (directory, profile)
}

#[test]
fn recover_give_up_of_an_unconfirmed_leftover_says_the_profile_was_removed_and_removes_it() {
    let _lock = crate::profile::kdf_slots::exclusive_memory_lock();
    let account = account_with_one_device();
    let directory = tempfile::tempdir().unwrap();
    let profile = directory.path().join("phone.db");
    unconfirmed_leftover(&account, &profile);
    let mut notes = Vec::new();

    run(give_up(
        &args(&account, profile.clone(), RecoverMode::GiveUp),
        NEW_PASSWORD,
        seed_bytes(&account),
        &mut notes,
    ))
    .unwrap();

    let shown = String::from_utf8(notes).unwrap();
    assert!(shown.contains(&account_id_text(&account)), "{shown}");
    assert!(
        shown.contains(
            "This device was given up: a list the node serves revokes this device's key. \
             The profile was removed."
        ),
        "{shown}"
    );
    assert!(!shown.contains(&account.seed), "the seed is never shown");
    assert_eq!(
        profile_files_in(&directory),
        Vec::<String>::new(),
        "the profile was removed"
    );
}

#[test]
fn a_stuck_profile_is_not_given_up_without_accept_data_loss_and_nothing_is_changed() {
    let _lock = crate::profile::kdf_slots::exclusive_memory_lock();
    let account = account_with_one_device();
    let (directory, profile) = stuck_profile(&account);
    let before = files_in(&directory);
    let mut notes = Vec::new();

    let error = run(give_up(
        &args(&account, profile.clone(), RecoverMode::GiveUp),
        NEW_PASSWORD,
        seed_bytes(&account),
        &mut notes,
    ))
    .unwrap_err();

    assert!(
        matches!(error, CommandError::StuckNeedsAcceptance),
        "{error}"
    );
    let shown = String::from_utf8(notes).unwrap();
    assert!(
        shown.contains("Giving up this device revokes its key for good"),
        "the user reads what the exit removes first: {shown}"
    );
    assert!(!shown.contains("The profile was removed"), "{shown}");
    assert_eq!(files_in(&directory), before, "the profile is untouched");
    Profile::open(&profile, NEW_PASSWORD).unwrap();
}

#[test]
fn a_stuck_profile_whose_key_the_node_serves_revoked_is_removed_with_accept_data_loss() {
    let _lock = crate::profile::kdf_slots::exclusive_memory_lock();
    let account = account_with_one_device();
    let (directory, profile) = stuck_profile(&account);
    // The device learns of the revocation the way it does at its next check of
    // the own list: the exit then signs nothing and removes the profile on the
    // list the node serves.
    {
        let opened = Profile::open(&profile, NEW_PASSWORD).unwrap();
        observe_served_list(&opened, &account.seed, &account.address);
    }
    let mut accepting = args(&account, profile.clone(), RecoverMode::GiveUp);
    accepting.accept_data_loss = true;
    let mut notes = Vec::new();

    run(give_up(
        &accepting,
        NEW_PASSWORD,
        seed_bytes(&account),
        &mut notes,
    ))
    .unwrap();

    let shown = String::from_utf8(notes).unwrap();
    assert!(
        shown.contains("Giving up this device revokes its key"),
        "{shown}"
    );
    assert!(
        shown.contains("The profile was removed."),
        "the removal is told: {shown}"
    );
    assert_eq!(
        profile_files_in(&directory),
        Vec::<String>::new(),
        "the profile was removed"
    );
}
