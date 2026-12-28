// SPDX-License-Identifier: AGPL-3.0-only
//! A recovery that ended half way (a power loss, for example), in ADR 0025
//! section 2.8.4, the recovery paragraph. Before its profile kept the first
//! `DeviceList` no node lists its key, so the profile never opens as an account;
//! after the list was confirmed it opens and says that its keys are not
//! published. Real profiles, keys and records; only the transport is a double.

use std::path::Path;

use super::{
    leftover::{PASSWORD, list_with, other_key, own_key, recovery_profile},
    *,
};
use crate::{
    profile::{Profile, ProfileError, RestoreStanding, environment::ProfileEnvironment},
    recovery::{Finish, GateResult, Removal},
};

/// The result of every ordinary open of the profile at `path`, by its name.
fn ordinary_opens(path: &Path) -> [(&'static str, Result<(), ProfileError>); 3] {
    let environment = ProfileEnvironment::for_open();
    [
        (
            "open_or_create",
            Profile::open_or_create(path, PASSWORD, SEED.as_bytes()).map(drop),
        ),
        (
            "open_or_create_as_device_in",
            Profile::open_or_create_as_device_in(
                path,
                PASSWORD,
                SEED.as_bytes(),
                SdkDeviceId::from_crypto(id(2)),
                &environment,
            )
            .map(drop),
        ),
        (
            "open_existing_in",
            Profile::open_existing_in(path, PASSWORD, &environment).map(drop),
        ),
    ]
}

#[test]
fn a_recovered_profile_that_kept_no_list_is_refused_by_every_ordinary_open() {
    let directory = tempfile::tempdir().unwrap();
    let (path, profile) = recovery_profile(&directory);
    assert!(!profile.has_kept_records().unwrap());
    drop(profile);

    for (open, result) in ordinary_opens(&path) {
        assert!(
            matches!(result, Err(ProfileError::ListingUnconfirmed)),
            "{open}: {result:?}"
        );
    }
    assert!(path.exists(), "a refused open removes nothing");
}

#[tokio::test]
async fn finishing_a_recovered_profile_that_kept_no_list_removes_it() {
    let directory = tempfile::tempdir().unwrap();
    let (path, profile) = recovery_profile(&directory);
    drop(profile);
    assert!(matches!(
        ordinary_opens(&path)[2].1,
        Err(ProfileError::ListingUnconfirmed)
    ));
    let node = OneNode::answering(vec![record(list_with(1, &[(1, other_key())]))]);

    let finished = candidate()
        .await
        .finish(
            &node,
            &path,
            PASSWORD,
            GateResult::PasswordVerified,
            0,
            &TestClock,
        )
        .await
        .unwrap();

    assert!(matches!(finished, Finish::Removed(Removal::NothingWasSent)));
    assert!(!path.exists());
    // The path is free: the next recovery makes its profile there.
    let _ = recovery_profile(&directory);
}

#[test]
fn a_first_device_and_a_linked_device_without_own_records_still_open() {
    for device in [1, 2] {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("profile.db");
        let open = || {
            Profile::open_or_create_as_device_in(
                &path,
                PASSWORD,
                SEED.as_bytes(),
                SdkDeviceId::from_crypto(id(device)),
                &ProfileEnvironment::for_open(),
            )
        };
        let made = open().unwrap();
        assert!(!made.has_kept_records().unwrap());
        drop(made);

        let opened = open().unwrap();

        assert_eq!(
            opened.restore_standing().unwrap(),
            RestoreStanding::NotARestore
        );
        drop(opened);
        let by_password =
            Profile::open_existing_in(&path, PASSWORD, &ProfileEnvironment::for_open());
        assert!(by_password.is_ok(), "device {device}");
    }
}

/// The profile at `path` opened as an account, and how far its restore came.
fn standing_at(path: &Path) -> RestoreStanding {
    Profile::open_existing_in(path, PASSWORD, &ProfileEnvironment::for_open())
        .unwrap()
        .restore_standing()
        .unwrap()
}

#[tokio::test]
async fn a_listed_profile_without_published_keys_says_so_and_a_complete_one_does_not() {
    const KEYS: usize = 2;
    let directory = tempfile::tempdir().unwrap();
    let (path, profile) = recovery_profile(&directory);
    let (doc, _) = records(SEED, 1, &[1]);
    let list = list_with(2, &[(1, other_key()), (2, own_key(&profile))]);
    let account = account_of(SEED).account_id().unwrap();
    profile
        .keep_first_unconfirmed_records(&account, &doc, &list)
        .unwrap();
    let found = || async {
        let node = OneNode::answering(vec![record(doc.clone()), record(list.clone())]);
        begin(&node, SEED).await.unwrap()
    };
    let shown = found().await;
    profile
        .confirm_listing(&account, shown.identity_doc.keys(), &shown.list)
        .unwrap();
    drop(profile);
    // Listed, and nothing of the publication was started.
    assert_eq!(standing_at(&path), RestoreStanding::KeysNotPublished);

    // The node went away in the middle: the publication is kept, not done.
    let silent = OneNode::answering(vec![]);
    let stopped = found()
        .await
        .resume(&silent, &path, PASSWORD, KEYS, &TestClock)
        .await;
    assert!(stopped.is_err());
    assert_eq!(standing_at(&path), RestoreStanding::KeysNotPublished);

    let taking = OneNode::answering(vec![
        DirectoryResponse::PublishBundle { version: 1 },
        DirectoryResponse::PublishPrekeys {
            stored: u32::try_from(KEYS).unwrap(),
            rejected: 0,
        },
    ]);
    let recovered = found()
        .await
        .resume(&taking, &path, PASSWORD, KEYS, &TestClock)
        .await;
    assert!(recovered.is_ok(), "{:?}", recovered.err());
    drop(recovered);
    assert_eq!(standing_at(&path), RestoreStanding::Complete);
}

/// A profile that kept no list opens for nobody, so a resume publishes no keys
/// for it, also when the node lists its key.
#[tokio::test]
async fn a_resume_of_a_profile_that_kept_no_list_sends_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let (path, profile) = recovery_profile(&directory);
    let (doc, _) = records(SEED, 1, &[1]);
    let list = list_with(2, &[(1, other_key()), (2, own_key(&profile))]);
    drop(profile);
    let candidate = begin(&OneNode::answering(vec![record(doc), record(list)]), SEED)
        .await
        .unwrap();
    let node = OneNode::answering(vec![]);

    let resumed = candidate
        .resume(&node, &path, PASSWORD, 2, &TestClock)
        .await;

    assert!(matches!(resumed, Err(RecoveryError::ListingNotConfirmed)));
    assert_eq!(node.connections(), 0);
    assert!(path.exists());
}
