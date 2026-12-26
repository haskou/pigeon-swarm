// SPDX-License-Identifier: AGPL-3.0-only
//! `recover --give-up` through the CLI, against a real `pigeon-node`: the giving up
//! of an unconfirmed recovery leftover, and of a profile whose publication is
//! stuck or whose device was removed from the account, which loses data and so
//! needs `--accept-data-loss`; and what `recover --finish` says of the profile it
//! settled. Seeds, keys, lists, signatures and profiles are real; every state is
//! made with public calls of the `sdk` against the node.

use pigeon_crypto::log_forms::{self, Watched};
use std::path::{Path, PathBuf};

use pigeon_platform::clock::SystemClock;
use pigeon_sdk::{
    DeviceFingerprint, DeviceId, PublishRequest, directory::DirectoryClient, error::TransportError,
    port::DirectoryConnector,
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
        pigeon_test_support::files::write(&target, std::fs::read(entry.path()).unwrap()).unwrap();
        pigeon_test_support::files::set_permissions(
            &target,
            entry.metadata().unwrap().permissions(),
        )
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
    let error = block_on(async {
        let late = crate::notice_support::recovery_of(&account.address, &account.seed).await;
        let first = crate::notice_support::recovery_of(&account.address, &account.seed).await;
        drop(
            first
                .activate(
                    &crate::notice_support::connector(),
                    &other.path().join("first.db"),
                    NEW_PASSWORD,
                    2,
                    &SystemClock,
                )
                .await
                .unwrap(),
        );
        late.activate(
            &crate::notice_support::connector(),
            profile,
            NEW_PASSWORD,
            2,
            &SystemClock,
        )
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
    block_on(async {
        let candidate = crate::notice_support::recovery_of(&account.address, &account.seed).await;
        let restored = crate::notice_support::reopen(&copy, NEW_PASSWORD);
        let authorization = restored.authorize(NEW_PASSWORD).unwrap();
        let mut node = DirectoryClient::new(
            crate::notice_support::connector()
                .connect_directory(pigeon_sdk::port::NetworkEntry::public(), &account.address)
                .await
                .unwrap(),
        );
        restored
            .publish_own_key_revocation(authorization, &mut node)
            .await
            .unwrap();
        drop(restored);
        let refused = candidate
            .resume(
                &crate::notice_support::connector(),
                &profile,
                NEW_PASSWORD,
                2,
                &SystemClock,
            )
            .await
            .err()
            .unwrap();
        assert!(matches!(refused, RecoveryError::Sdk(_)), "{refused}");
    });
    (directory, profile)
}

#[test]
fn recover_give_up_of_an_unconfirmed_leftover_says_the_profile_was_removed_and_removes_it() {
    let account = account_with_one_device();
    let directory = tempfile::tempdir().unwrap();
    let profile = directory.path().join("phone.db");
    unconfirmed_leftover(&account, &profile);
    let mut notes = Vec::new();

    block_on(give_up(
        &args(&account, profile.clone(), RecoverMode::GiveUp),
        NEW_PASSWORD,
        seed_bytes(&account),
        &mut notes,
    ))
    .unwrap();

    let shown = String::from_utf8(notes).unwrap();
    assert_eq!(
        shown,
        format!(
            "Account found on the node: {}\nGiving up the unconfirmed profile of this device on \
             it.\nThis device was given up: a list the node serves revokes this device's key. The \
             profile was removed.\n",
            account_id_text(&account)
        )
    );
    log_forms::assert_no_leaks(&shown, &[Watched::text("the seed", &account.seed)]);
    assert_eq!(
        profile_files_in(&directory),
        Vec::<String>::new(),
        "the profile was removed"
    );
}

#[test]
fn recover_finish_calls_the_profile_it_settled_unconfirmed() {
    let account = account_with_one_device();
    let directory = tempfile::tempdir().unwrap();
    let profile = directory.path().join("phone.db");
    unconfirmed_leftover(&account, &profile);
    let mut notes = Vec::new();

    let error = block_on(finish(
        &args(&account, profile, RecoverMode::Finish),
        NEW_PASSWORD,
        seed_bytes(&account),
        &mut notes,
    ))
    .unwrap_err();

    assert!(
        matches!(error, CommandError::RecoveryRemoved { .. }),
        "another device holds its id, so its key is revoked: {error}"
    );
    assert_eq!(
        String::from_utf8(notes).unwrap(),
        format!(
            "Account found on the node: {}\nSettled the unconfirmed profile of this device on it.\n",
            account_id_text(&account)
        )
    );
}

#[test]
fn recover_finish_never_calls_a_confirmed_profile_unconfirmed() {
    let account = account_with_one_device();
    let directory = tempfile::tempdir().unwrap();
    let profile = directory.path().join("phone.db");
    recovery_that_stopped_at_the_bundle_step(&account, &profile);
    let mut notes = Vec::new();

    let error = block_on(finish(
        &args(&account, profile, RecoverMode::Finish),
        NEW_PASSWORD,
        seed_bytes(&account),
        &mut notes,
    ))
    .unwrap_err();

    assert!(matches!(error, CommandError::ListingConfirmed), "{error}");
    assert_eq!(
        String::from_utf8(notes).unwrap(),
        format!("Account found on the node: {}\n", account_id_text(&account))
    );
}

/// The first line of what `recover --give-up` shows for a removed device.
const REMOVED_HEADING: &str = "This device was removed from the account. Deleting removes this \
    profile and everything stored in it, messages included. Your account, your other devices and \
    your recovery seed stay as they are.\n";

/// Everything `recover --give-up` prints when it stops before the exit: the account it found, the
/// profile with no word on its listing, which is confirmed here, then `heading`, the device of the
/// empty profile at `profile` with its five counts, and `closing`.
fn printed_before_the_exit(
    account: &OneDevice,
    profile: &Path,
    heading: &str,
    closing: &str,
) -> String {
    let account_id = account_id_text(account);
    let key = crate::notice_support::reopen(profile, NEW_PASSWORD)
        .device_public_key()
        .unwrap();
    let fingerprint = DeviceFingerprint::of(&key);
    format!(
        "Account found on the node: {account_id}\nGiving up the profile of this device on it.\n\
         {heading}  device 2 (fingerprint {fingerprint})\n  stored contacts: 0\n  \
         accepted correspondents: 0\n  write grants: 0\n  contacts with a stored session: 0\n  \
         mailboxes: 0\n{closing}"
    )
}

#[test]
fn a_stuck_profile_whose_key_the_node_serves_revoked_is_kept_without_accept_data_loss() {
    let account = account_with_one_device();
    let (directory, profile) = stuck_profile(&account);
    let before = files_in(&directory);
    let mut notes = Vec::new();

    let error = block_on(give_up(
        &args(&account, profile.clone(), RecoverMode::GiveUp),
        NEW_PASSWORD,
        seed_bytes(&account),
        &mut notes,
    ))
    .unwrap_err();

    assert!(
        matches!(error, CommandError::RemovedNeedsAcceptance),
        "{error}"
    );
    assert_eq!(files_in(&directory), before, "the profile is untouched");
    assert_eq!(
        String::from_utf8(notes).unwrap(),
        printed_before_the_exit(&account, &profile, REMOVED_HEADING, ""),
        "the user reads what the deletion removes first"
    );
}

#[test]
fn a_stuck_profile_whose_key_the_node_serves_revoked_is_removed_with_accept_data_loss() {
    let account = account_with_one_device();
    let (directory, profile) = stuck_profile(&account);
    // The device learns of the revocation the way it does at its next check of
    // the own list: the exit then signs nothing and removes the profile on the
    // list the node serves.
    {
        let opened = crate::notice_support::reopen(&profile, NEW_PASSWORD);
        observe_served_list(&opened, &account.seed, &account.address);
    }
    let mut accepting = args(&account, profile.clone(), RecoverMode::GiveUp);
    accepting.accept_data_loss = true;
    let mut notes = Vec::new();

    block_on(give_up(
        &accepting,
        NEW_PASSWORD,
        seed_bytes(&account),
        &mut notes,
    ))
    .unwrap();

    let shown = String::from_utf8(notes).unwrap();
    assert!(shown.contains(REMOVED_HEADING), "{shown}");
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

/// Reaches another node than the one that was asked for.
struct AnotherNode(String);

impl DirectoryConnector for AnotherNode {
    type Node = <pigeon_libp2p_client::Libp2pConnector as DirectoryConnector>::Node;

    async fn connect_directory(
        &self,
        entry: pigeon_sdk::port::NetworkEntry<'_>,
        _address: &str,
    ) -> Result<Self::Node, TransportError> {
        crate::notice_support::connector()
            .connect_directory(entry, &self.0)
            .await
    }
}

/// A profile whose publication is in progress and whose key the node lists: the
/// signed bundle reached only a node that does not know the account.
fn stuck_and_still_listed(account: &OneDevice) -> (tempfile::TempDir, PathBuf) {
    let directory = tempfile::tempdir().unwrap();
    let profile = directory.path().join("phone.db");
    recovery_that_stopped_at_the_bundle_step(account, &profile);
    let (_stranger, address) = crate::notice_support::identity_node_with(&[]);
    let refused = block_on(async {
        crate::notice_support::recovery_of(&account.address, &account.seed)
            .await
            .resume(
                &AnotherNode(address),
                &profile,
                NEW_PASSWORD,
                2,
                &SystemClock,
            )
            .await
            .err()
            .unwrap()
    });
    assert!(
        matches!(refused, RecoveryError::Sdk(SdkError::Transport(_))),
        "{refused}"
    );
    (directory, profile)
}

#[test]
fn a_stuck_profile_whose_key_is_still_listed_shows_the_revocation_and_nothing_is_changed() {
    let account = account_with_one_device();
    let (directory, profile) = stuck_and_still_listed(&account);
    let before = files_in(&directory);
    let mut notes = Vec::new();

    let error = block_on(give_up(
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
    assert_eq!(files_in(&directory), before, "the profile is untouched");
    assert_eq!(
        String::from_utf8(notes).unwrap(),
        printed_before_the_exit(
            &account,
            &profile,
            "Giving up this device revokes its key for good and removes this profile and \
             everything stored in it, messages included.\n",
            "A key that published after the backup this profile was restored from is revoked too: \
             the revocation holds for every copy of the key. Your account and the other devices \
             stay as they are.\n",
        ),
        "the user reads that the messages go and that the key is revoked for good, in every copy"
    );
}

/// The first device of `account` removes the device of the profile at `profile`.
fn remove_from_the_first_device(account: &OneDevice, profile: &Path) {
    let key = crate::notice_support::reopen(profile, NEW_PASSWORD)
        .device_public_key()
        .unwrap();
    let first = crate::notice_support::reopen(&account.first_profile, PASSWORD.as_bytes());
    let authorization = first.authorize(PASSWORD.as_bytes()).unwrap();
    let revoked = block_on(async {
        let node = crate::notice_support::connector()
            .connect_directory(pigeon_sdk::port::NetworkEntry::public(), &account.address)
            .await
            .unwrap();
        first
            .publish_device_revocation(authorization, &mut DirectoryClient::new(node), &key)
            .await
            .unwrap()
    });
    assert!(revoked.published);
}

/// As `account_with_one_device`, on a node that answers every request of a test whose commands
/// together ask more than the default burst of one source.
fn account_on_a_busy_node() -> OneDevice {
    let (node, address) = crate::notice_support::identity_node_with(&[
        "--requests-per-second",
        "200",
        "--request-burst",
        "200",
    ]);
    let directory = tempfile::tempdir().unwrap();
    let first_profile = directory.path().join("first.db");
    let (mut identity, seed) = crate::notice_support::new_identity(&first_profile);
    let request = PublishRequest {
        node_address: address.clone(),
        networks: vec![b"public".to_vec()],
        one_time_prekeys: 3,
    };
    block_on(identity.publish(&crate::notice_support::connector(), &request, &SystemClock))
        .unwrap();
    drop(identity);
    OneDevice {
        node,
        address,
        seed: seed.canonical,
        checked_seed: seed.checked,
        first_profile,
        directory,
    }
}

/// The way of a person: `--resume` names `--give-up`, which shows what goes and stops, goes on
/// with the flag, and leaves the path free for a new recovery.
#[test]
fn a_removed_device_is_led_from_resume_to_give_up_and_its_path_takes_a_new_recovery() {
    let account = account_on_a_busy_node();
    let directory = tempfile::tempdir().unwrap();
    let profile = directory.path().join("phone.db");
    recovery_that_stopped_at_the_bundle_step(&account, &profile);
    remove_from_the_first_device(&account, &profile);
    let before = files_in(&directory);
    let mut notes = Vec::new();

    let resumed = block_on(resume(
        &args(&account, profile.clone(), RecoverMode::Resume),
        NEW_PASSWORD,
        seed_bytes(&account),
        &mut notes,
    ))
    .unwrap_err();
    let kept = block_on(give_up(
        &args(&account, profile.clone(), RecoverMode::GiveUp),
        NEW_PASSWORD,
        seed_bytes(&account),
        &mut notes,
    ))
    .unwrap_err();

    assert!(
        matches!(resumed, CommandError::RecoveredDeviceRemoved),
        "{resumed}"
    );
    assert!(
        resumed.to_string().contains("`recover --give-up`"),
        "{resumed}"
    );
    assert!(
        matches!(kept, CommandError::RemovedNeedsAcceptance),
        "{kept}"
    );
    assert!(kept.to_string().contains("`--accept-data-loss`"), "{kept}");
    assert_eq!(
        files_in(&directory),
        before,
        "nothing went without the flag"
    );
    let mut accepting = args(&account, profile.clone(), RecoverMode::GiveUp);
    accepting.accept_data_loss = true;
    block_on(give_up(
        &accepting,
        NEW_PASSWORD,
        seed_bytes(&account),
        &mut notes,
    ))
    .unwrap();
    assert_eq!(profile_files_in(&directory), Vec::<String>::new());
    let shown = String::from_utf8(notes).unwrap();
    assert_eq!(shown.matches(REMOVED_HEADING).count(), 2, "{shown}");
    for line in [
        "  device 2 (fingerprint ",
        "  stored contacts: 0\n",
        "  accepted correspondents: 0\n",
        "  write grants: 0\n",
        "  contacts with a stored session: 0\n",
        "  mailboxes: 0\n",
    ] {
        assert!(shown.contains(line), "{line:?} is missing: {shown}");
    }
    assert!(
        shown.contains(
            "This device was given up: a list the node serves revokes this device's key. \
             The profile was removed."
        ),
        "{shown}"
    );
    log_forms::assert_no_leaks(
        &format!("{shown}{resumed}{kept}"),
        &[
            Watched::text("the seed", &account.seed),
            Watched::text("the password", std::str::from_utf8(NEW_PASSWORD).unwrap()),
        ],
    );
    block_on(recover(
        &args(&account, profile.clone(), RecoverMode::Recover),
        NEW_PASSWORD,
        seed_bytes(&account),
        &mut Vec::new(),
    ))
    .unwrap();
}

#[test]
fn giving_up_a_confirmed_profile_whose_removal_is_not_shown_names_resume_and_another_node() {
    let account = account_with_one_device();
    let directory = tempfile::tempdir().unwrap();
    let profile = directory.path().join("phone.db");
    recovery_that_stopped_at_the_bundle_step(&account, &profile);
    let before = files_in(&directory);
    let mut notes = Vec::new();

    let error = block_on(give_up(
        &args(&account, profile.clone(), RecoverMode::GiveUp),
        NEW_PASSWORD,
        seed_bytes(&account),
        &mut notes,
    ))
    .unwrap_err();

    assert!(
        matches!(error, CommandError::ConfirmedAndRemovalNotShown),
        "{error}"
    );
    let text = error.to_string();
    assert!(text.contains("`recover --resume`"), "{text}");
    assert!(text.contains("another node of the account"), "{text}");
    let shown = String::from_utf8(notes).unwrap();
    assert!(!shown.contains(REMOVED_HEADING), "{shown}");
    assert_eq!(files_in(&directory), before);
    crate::notice_support::reopen(&profile, NEW_PASSWORD);
}

/// No recovery made this profile, so neither exit of a recovery removes it.
#[test]
fn giving_up_the_profile_of_a_linked_device_is_refused_and_keeps_it() {
    let account = account_with_one_device();
    let directory = tempfile::tempdir().unwrap();
    let profile = directory.path().join("phone.db");
    drop(
        pigeon_sdk::Profile::open_or_create_as_device_in(
            &profile,
            NEW_PASSWORD,
            account.seed.as_bytes(),
            DeviceId::new(2).unwrap(),
            &crate::profile::profile_environment(),
        )
        .unwrap(),
    );

    let error = block_on(give_up(
        &args(&account, profile.clone(), RecoverMode::GiveUp),
        NEW_PASSWORD,
        seed_bytes(&account),
        &mut Vec::new(),
    ))
    .unwrap_err();

    assert!(
        matches!(
            error,
            CommandError::Recovery(RecoveryError::NotARecoveryLeftover)
        ),
        "{error}"
    );
    crate::notice_support::reopen(&profile, NEW_PASSWORD);
}
