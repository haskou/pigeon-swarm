// SPDX-License-Identifier: AGPL-3.0-only
//! The deletion of a recovery profile whose device was removed from the account (ADR 0025 section
//! 9.9, recovery from the seed, point 6), and the resume of such a profile. Which list is a proof,
//! what each refusal is, and what a refusal leaves on the disk. Seeds, keys, lists, signatures and
//! profiles are real; only the transport is a double. The same exit against a real node is in
//! `tests/it/recovery/removed_device.rs` of `pigeon-libp2p-client`.

use std::path::{Path, PathBuf};

use pigeon_crypto::{
    device_auth::DeviceAuthPublicKey,
    identity_records::device_list::{DeviceSet, observation::intended::ListIntent},
    mothers::{SignatureHalf, flipped_device_list},
};
use pigeon_store::{
    error::{PrekeyError, StoreError},
    key_files::ProfileRemoved,
};

use super::{
    leftover::{PASSWORD, other_key, own_key, recovery_profile},
    *,
};
use crate::{
    own_list::RevocationWitness,
    profile::{
        Profile, ProfileError, RemovalPreview, environment::ProfileEnvironment,
        test_mailboxes::add_own_mailbox,
    },
    recovery::GateResult,
    test_support::{
        account::TestAccount,
        signing::{self, CheckpointEntry, live, tombstone},
    },
};

mod removal;

/// The version of the list that first listed the device of the recovery.
const LISTED_AT: u64 = 2;
/// The version of the list the profile kept: one above, as after a list signed again.
const KEPT: u64 = 3;

/// The profile of a recovery whose listing was confirmed and whose keys never went out, closed.
struct Stopped {
    directory: tempfile::TempDir,
    path: PathBuf,
    account: TestAccount,
    /// The key of the first device of the account.
    first: DeviceAuthPublicKey,
    /// The key of the device that the recovery made.
    own: DeviceAuthPublicKey,
    /// The list the profile kept, which lists both.
    kept: Vec<u8>,
}

impl Stopped {
    /// The recovery stopped after the node showed its list.
    async fn confirmed() -> Self {
        let (stopped, profile) = Self::created();
        stopped.keep_first(&profile);
        let shown = stopped.candidate(&stopped.kept).await;
        profile
            .confirm_listing(
                &stopped.account.account_id(),
                shown.identity_doc.keys(),
                &shown.list,
            )
            .unwrap();
        stopped
    }

    /// The recovery stopped after it kept its list and before a node showed it.
    fn unconfirmed() -> Self {
        let (stopped, profile) = Self::created();
        stopped.keep_first(&profile);
        stopped
    }

    /// The files from before the first kept list.
    fn without_a_kept_list() -> Self {
        Self::created().0
    }

    fn created() -> (Self, Profile) {
        let directory = tempfile::tempdir().unwrap();
        let (path, profile) = recovery_profile(&directory);
        let account = TestAccount::provisioning_a();
        let (first, own) = (other_key(), own_key(&profile));
        let kept =
            account.checkpoint_list(KEPT, 0, 0, &[live(1, first, 1), live(2, own, LISTED_AT)]);
        let stopped = Self {
            directory,
            path,
            account,
            first,
            own,
            kept,
        };
        (stopped, profile)
    }

    fn keep_first(&self, profile: &Profile) {
        profile
            .keep_first_unconfirmed_records(
                &self.account.account_id(),
                &self.account.identity_doc(),
                &self.kept,
            )
            .unwrap();
    }

    /// A list of the account at `version` under `floor`, with the first device and `more`.
    fn list(&self, version: u64, floor: u64, more: &[CheckpointEntry]) -> Vec<u8> {
        let entries: Vec<CheckpointEntry> = std::iter::once(live(1, self.first, 1))
            .chain(more.iter().copied())
            .collect();
        self.account
            .checkpoint_list(version, floor, u32::from(floor > 0), &entries)
    }

    /// The list of `version` in which the first device removed this one.
    fn revoking(&self, version: u64) -> Vec<u8> {
        self.list(version, 0, &[tombstone(2, self.own, LISTED_AT)])
    }

    async fn looked_up(&self, served: &[u8]) -> Result<RecoveryCandidate, RecoveryError> {
        let node = OneNode::answering(vec![
            record(self.account.identity_doc()),
            record(served.to_vec()),
        ]);
        begin(&node, SEED).await
    }

    /// The account found at a node that serves `served`.
    async fn candidate(&self, served: &[u8]) -> RecoveryCandidate {
        self.looked_up(served).await.unwrap()
    }

    fn open(&self) -> Profile {
        let seed = crate::test_support::seed::from_provisioning(SEED.as_bytes()).unwrap();
        Profile::open_unconfirmed_with_seed(
            &self.path,
            PASSWORD,
            &seed,
            &ProfileEnvironment::for_open(),
        )
        .unwrap()
    }

    /// What the profile holds now, read without the proof that the public call asks for.
    fn preview(&self) -> RemovalPreview {
        self.open().removal_preview().unwrap()
    }

    async fn resume(&self, served: &[u8], node: &OneNode) -> Result<(), RecoveryError> {
        self.candidate(served)
            .await
            .resume(node, &self.path, PASSWORD, 2, &TestClock)
            .await
            .map(drop)
    }

    async fn preview_at(&self, served: &[u8]) -> Result<RemovalPreview, RecoveryError> {
        self.candidate(served)
            .await
            .preview_removed_device(&self.path, PASSWORD)
    }

    async fn delete_at(
        &self,
        served: &[u8],
        preview: RemovalPreview,
    ) -> Result<ProfileRemoved, RecoveryError> {
        self.candidate(served).await.delete_removed_device_profile(
            &self.path,
            PASSWORD,
            GateResult::PasswordVerified,
            preview,
        )
    }

    /// Every file of the folder with its bytes.
    fn files(&self) -> Vec<(String, Vec<u8>)> {
        files_in(self.directory.path())
    }

    /// Both calls refuse as `is_the_refusal` says and leave every byte.
    async fn assert_both_refuse(
        &self,
        row: &str,
        served: &[u8],
        is_the_refusal: fn(&RecoveryError) -> bool,
    ) {
        let preview = self.preview();
        let before = self.files();

        let shown = self.preview_at(served).await.err().unwrap();
        let deleted = self.delete_at(served, preview).await.err().unwrap();

        assert!(is_the_refusal(&shown), "{row}: {shown}");
        assert!(is_the_refusal(&deleted), "{row}: {deleted}");
        assert!(self.files() == before, "{row}: a file changed");
    }

    /// Both calls take `served` as the proof, and only the lock file stays.
    async fn assert_deleted(&self, row: &str, served: &[u8]) {
        let preview = self.preview_at(served).await.unwrap();
        assert_eq!(preview.device_id().get(), 2, "{row}");

        let removed = self.delete_at(served, preview).await.unwrap();

        assert_eq!(removed, ProfileRemoved::Complete, "{row}");
        assert_only_the_lock_file_stays(self.directory.path());
    }
}

fn files_in(directory: &Path) -> Vec<(String, Vec<u8>)> {
    let mut files: Vec<(String, Vec<u8>)> = std::fs::read_dir(directory)
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            let bytes = std::fs::read(entry.path()).unwrap();
            (entry.file_name().to_string_lossy().into_owned(), bytes)
        })
        .collect();
    files.sort();
    files
}

fn assert_only_the_lock_file_stays(directory: &Path) {
    assert_eq!(
        files_in(directory),
        [("profile.db.lock".to_owned(), Vec::new())]
    );
}

const fn is_removal_not_shown(error: &RecoveryError) -> bool {
    matches!(error, RecoveryError::RemovalNotShown)
}

fn is_already_published(error: &RecoveryError) -> bool {
    matches!(
        error,
        RecoveryError::Sdk(error)
            if *error == SdkError::from(StoreError::Prekey(PrekeyError::PrivatePrekeysAlreadyHeld))
    )
}

/// Each list a node can serve that is no proof of the removal. The resume comes first and observes
/// the list, so the refusals after it have nothing left to write. It goes on to the node only for
/// the list that names the key alone under its id.
#[tokio::test]
async fn a_list_that_does_not_show_the_removal_deletes_nothing() {
    type Served = fn(&Stopped) -> Vec<u8>;
    type Refusal = fn(&RecoveryError) -> bool;
    const NOT_CONFIRMED: Refusal = |error| matches!(error, RecoveryError::ListingNotConfirmed);
    const NOT_REACHED: Refusal = |error| {
        matches!(
            error,
            RecoveryError::Sdk(SdkError::Transport(TransportError::Connect(_)))
        )
    };
    let rows: [(&str, Refusal, Served); 6] = [
        ("the key is still listed", NOT_REACHED, |stopped| {
            stopped.kept.clone()
        }),
        ("a list from before the restore", NOT_CONFIRMED, |stopped| {
            stopped.list(1, 0, &[])
        }),
        (
            "a newer list without the key and without a floor",
            NOT_CONFIRMED,
            |stopped| stopped.list(KEPT + 1, 0, &[]),
        ),
        (
            "a floor equal to the version that listed the key",
            NOT_CONFIRMED,
            |stopped| stopped.list(KEPT + 1, LISTED_AT, &[]),
        ),
        (
            "another key beside it under its id",
            NOT_CONFIRMED,
            |stopped| {
                stopped.list(
                    KEPT + 1,
                    0,
                    &[
                        live(2, stopped.own, LISTED_AT),
                        live(2, other_key(), KEPT + 1),
                    ],
                )
            },
        ),
        (
            "a fork at the kept version without the key",
            NOT_CONFIRMED,
            |stopped| stopped.list(KEPT, 0, &[]),
        ),
    ];
    for (row, is_the_refusal, served) in rows {
        let stopped = Stopped::confirmed().await;
        let served = served(&stopped);

        let resumed = stopped
            .resume(&served, &OneNode::unreachable())
            .await
            .err()
            .unwrap();

        assert!(is_the_refusal(&resumed), "{row}: {resumed}");
        stopped
            .assert_both_refuse(row, &served, is_removal_not_shown)
            .await;
    }
}

#[tokio::test]
async fn a_tombstone_proves_the_removal_whatever_the_version_of_its_list() {
    for (row, version) in [
        ("a newer list", KEPT + 1),
        ("a fork at the kept version", KEPT),
        ("a list one below the kept version", KEPT - 1),
    ] {
        let stopped = Stopped::confirmed().await;
        let served = stopped.revoking(version);
        let node = OneNode::answering(vec![]);

        let resumed = stopped.resume(&served, &node).await.err().unwrap();

        assert!(
            matches!(resumed, RecoveryError::DeviceRemoved),
            "{row}: {resumed}"
        );
        assert_eq!(node.connections(), 0, "{row}");
        stopped.assert_deleted(row, &served).await;
    }
}

#[tokio::test]
async fn a_floor_that_dropped_the_key_proves_the_removal() {
    let stopped = Stopped::confirmed().await;
    let served = stopped.list(KEPT + 2, LISTED_AT + 1, &[]);
    let node = OneNode::answering(vec![]);

    let resumed = stopped.resume(&served, &node).await.err().unwrap();

    assert!(matches!(resumed, RecoveryError::DeviceRemoved), "{resumed}");
    assert_eq!(node.connections(), 0);
    stopped.assert_deleted("a floor", &served).await;
}

#[tokio::test]
async fn a_list_that_does_not_verify_makes_no_candidate_and_changes_no_file() {
    let stopped = Stopped::confirmed().await;
    let revoking = stopped.revoking(KEPT + 1);
    let (_, of_another_account) = records(OTHER_SEED, KEPT + 1, &[1]);
    let mut not_canonical = revoking.clone();
    not_canonical.push(0);
    let before = stopped.files();

    for (row, served) in [
        ("a list of another account", of_another_account),
        (
            "a broken classical signature",
            flipped_device_list(&revoking, SignatureHalf::Classical),
        ),
        (
            "a broken post-quantum signature",
            flipped_device_list(&revoking, SignatureHalf::PostQuantum),
        ),
        ("a list with a byte too many", not_canonical),
    ] {
        let refused = stopped.looked_up(&served).await.err().unwrap();

        assert!(
            matches!(refused, RecoveryError::DeviceList(_)),
            "{row}: {refused}"
        );
    }
    assert!(stopped.files() == before, "a file changed");
}

#[tokio::test]
async fn the_profile_of_another_account_is_refused_and_kept() {
    let stopped = Stopped::confirmed().await;
    let served = stopped.revoking(KEPT + 1);
    let preview = stopped.preview();
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("profile.db");
    let seed = crate::test_support::seed::from_provisioning(OTHER_SEED.as_bytes()).unwrap();
    drop(
        Profile::create_with_seed_as_device(
            &path,
            PASSWORD,
            &seed,
            id(2),
            &ProfileEnvironment::for_open(),
        )
        .unwrap(),
    );
    let before = files_in(directory.path());

    let shown = stopped
        .candidate(&served)
        .await
        .preview_removed_device(&path, PASSWORD)
        .err()
        .unwrap();
    let deleted = stopped
        .candidate(&served)
        .await
        .delete_removed_device_profile(&path, PASSWORD, GateResult::PasswordVerified, preview)
        .err()
        .unwrap();

    for error in [shown, deleted] {
        assert!(
            matches!(error, RecoveryError::Profile(ProfileError::AccountMismatch)),
            "{error}"
        );
    }
    assert!(files_in(directory.path()) == before, "a file changed");
}

/// A node with an old list cannot make a removed device publish: the profile holds the removal
/// from the first call that read it. What the profile holds is no proof for a deletion.
#[tokio::test]
async fn a_resume_that_saw_the_removal_never_publishes_at_an_old_node() {
    for the_resume_saw_it in [true, false] {
        let stopped = Stopped::confirmed().await;
        let revoking = stopped.revoking(KEPT + 1);
        if the_resume_saw_it {
            let saw = stopped.resume(&revoking, &OneNode::unreachable()).await;
            assert!(matches!(saw, Err(RecoveryError::DeviceRemoved)), "{saw:?}");
        } else {
            stopped.preview_at(&revoking).await.unwrap();
        }
        let old_node = OneNode::answering(vec![]);

        let resumed = stopped.resume(&stopped.kept, &old_node).await;

        assert!(
            matches!(resumed, Err(RecoveryError::Sdk(SdkError::OwnDeviceRemoved))),
            "{the_resume_saw_it}: {resumed:?}"
        );
        assert_eq!(old_node.connections(), 0, "{the_resume_saw_it}");
        assert_eq!(stopped.open().held_one_time_prekey_ids().unwrap().len(), 0);
        stopped
            .assert_both_refuse("an old node", &stopped.kept, is_removal_not_shown)
            .await;
    }
}

#[tokio::test]
async fn a_profile_that_kept_its_own_revocation_never_publishes_at_a_node_that_lists_it() {
    let stopped = Stopped::confirmed().await;
    let mut devices = DeviceSet::new();
    devices.add(id(1), stopped.first).unwrap();
    devices.add(id(2), stopped.own).unwrap();
    devices.revoke(&stopped.own).unwrap();
    let signed = signing::device_list_with_intent(
        &stopped.account.signer(),
        KEPT + 1,
        &devices,
        &ListIntent {
            listed: None,
            revoked: &[stopped.own],
        },
    )
    .unwrap();
    drop(
        stopped
            .open()
            .keep_revoking_records(
                &stopped.account.account_id(),
                &stopped.account.identity_doc(),
                signed,
                &RevocationWitness::for_test(None),
            )
            .unwrap(),
    );
    let node = OneNode::answering(vec![]);

    let resumed = stopped.resume(&stopped.kept, &node).await;

    assert!(
        matches!(resumed, Err(RecoveryError::Sdk(SdkError::OwnDeviceRemoved))),
        "{resumed:?}"
    );
    assert_eq!(node.connections(), 0);
}

#[tokio::test]
async fn a_refused_gate_deletes_nothing_and_opens_nothing() {
    let stopped = Stopped::confirmed().await;
    let served = stopped.revoking(KEPT + 1);
    let preview = stopped.preview();
    let candidate = stopped.candidate(&served).await;
    // Held open here: an open by the call would be refused with another error.
    let held = stopped.open();

    let refused = candidate
        .delete_removed_device_profile(&stopped.path, PASSWORD, GateResult::Refused, preview)
        .err()
        .unwrap();

    assert!(matches!(refused, RecoveryError::GateRefused), "{refused}");
    drop(held);
    drop(stopped.open());
}

#[tokio::test]
async fn a_wrong_password_deletes_nothing() {
    let stopped = Stopped::confirmed().await;
    let served = stopped.revoking(KEPT + 1);
    let preview = stopped.preview();
    let before = stopped.files();

    let shown = stopped
        .candidate(&served)
        .await
        .preview_removed_device(&stopped.path, b"not the password")
        .err()
        .unwrap();
    let deleted = stopped
        .candidate(&served)
        .await
        .delete_removed_device_profile(
            &stopped.path,
            b"not the password",
            GateResult::PasswordVerified,
            preview,
        )
        .err()
        .unwrap();

    for error in [shown, deleted] {
        assert!(
            matches!(error, RecoveryError::Profile(ProfileError::Protection(_))),
            "{error}"
        );
    }
    assert!(stopped.files() == before, "a file changed");
}

/// A profile whose keys were published opens as an account and is deleted there.
#[tokio::test]
async fn a_published_profile_is_refused_by_both_calls_and_by_the_resume() {
    let stopped = Stopped::confirmed().await;
    let taking = OneNode::answering(vec![
        DirectoryResponse::PublishBundle { version: 1 },
        DirectoryResponse::PublishPrekeys {
            stored: 2,
            rejected: 0,
        },
    ]);
    stopped.resume(&stopped.kept, &taking).await.unwrap();
    let served = stopped.revoking(KEPT + 1);

    let resumed = stopped
        .resume(&served, &OneNode::unreachable())
        .await
        .err()
        .unwrap();

    assert!(is_already_published(&resumed), "{resumed}");
    stopped
        .assert_both_refuse("a published profile", &served, is_already_published)
        .await;
}

/// The finishing and the giving up end this state, also when the list revokes the key.
#[tokio::test]
async fn a_profile_whose_listing_is_unconfirmed_is_refused_by_both_calls() {
    let stopped = Stopped::unconfirmed();
    let served = stopped.revoking(KEPT + 1);
    let node = OneNode::answering(vec![]);

    let resumed = stopped.resume(&served, &node).await;

    assert!(
        matches!(resumed, Err(RecoveryError::ListingNotConfirmed)),
        "{resumed:?}"
    );
    assert_eq!(node.connections(), 0);
    stopped
        .assert_both_refuse("an unconfirmed listing", &served, |error| {
            matches!(
                error,
                RecoveryError::Profile(ProfileError::ListingUnconfirmed)
            )
        })
        .await;
}

#[tokio::test]
async fn the_profile_of_a_first_or_a_linked_device_is_refused_by_both_calls() {
    for device in [1, 2] {
        let mut stopped = Stopped::without_a_kept_list();
        stopped.directory = tempfile::tempdir().unwrap();
        stopped.path = stopped.directory.path().join("profile.db");
        let profile = Profile::open_or_create_as_device_in(
            &stopped.path,
            PASSWORD,
            SEED.as_bytes(),
            SdkDeviceId::from_crypto(id(device)),
            &ProfileEnvironment::for_open(),
        )
        .unwrap();
        stopped.own = own_key(&profile);
        drop(profile);
        let served = stopped.list(KEPT, 0, &[tombstone(device, stopped.own, LISTED_AT)]);

        stopped
            .assert_both_refuse("not made by a recovery", &served, |error| {
                matches!(error, RecoveryError::NotARecoveryLeftover)
            })
            .await;
    }
}

#[tokio::test]
async fn a_preview_of_another_profile_deletes_nothing() {
    let stopped = Stopped::confirmed().await;
    let another = Stopped::confirmed().await.preview();
    let served = stopped.revoking(KEPT + 1);
    stopped.preview_at(&served).await.unwrap();
    let before = stopped.files();

    let refused = stopped.delete_at(&served, another).await.err().unwrap();

    assert!(
        matches!(refused, RecoveryError::PreviewForAnotherProfile),
        "{refused}"
    );
    assert!(stopped.files() == before, "a file changed");
}

#[tokio::test]
async fn a_preview_older_than_the_data_deletes_nothing() {
    let stopped = Stopped::confirmed().await;
    let served = stopped.revoking(KEPT + 1);
    let preview = stopped.preview_at(&served).await.unwrap();
    add_own_mailbox(&stopped.open(), b"public");
    let before = stopped.files();

    let refused = stopped.delete_at(&served, preview).await.err().unwrap();

    assert!(
        matches!(refused, RecoveryError::PreviewOlderThanTheData),
        "{refused}"
    );
    assert!(stopped.files() == before, "a file changed");
}

/// The files were copied before the first kept list and put back after a node listed the key.
#[tokio::test]
async fn a_copy_from_before_the_first_kept_list_is_deleted_once_a_list_revokes_its_key() {
    let stopped = Stopped::without_a_kept_list();
    let served = stopped.revoking(KEPT + 1);

    let resumed = stopped.resume(&served, &OneNode::unreachable()).await;

    assert!(
        matches!(resumed, Err(RecoveryError::DeviceRemoved)),
        "{resumed:?}"
    );
    stopped.assert_deleted("a restored copy", &served).await;
}

#[tokio::test]
async fn a_copy_from_before_the_first_kept_list_is_kept_while_its_key_is_listed() {
    let stopped = Stopped::without_a_kept_list();

    let resumed = stopped.resume(&stopped.kept, &OneNode::unreachable()).await;

    assert!(
        matches!(resumed, Err(RecoveryError::ListingNotConfirmed)),
        "{resumed:?}"
    );
    stopped
        .assert_both_refuse("a restored copy", &stopped.kept, is_removal_not_shown)
        .await;
}
