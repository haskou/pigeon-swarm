// SPDX-License-Identifier: AGPL-3.0-only
//! The removal of an open profile whose account was never signed (ADR 0014 section 2.9.1): it goes
//! whole, and a profile in every other state is refused with its files as they were.
//!
//! Every state is made the way a profile comes to it. What the records of the profile decide is
//! tested in `profile/tests/never_signed_removal.rs`.

use std::path::Path;

use pigeon_platform::profile_lock::{LockError, ProfileLock};

use super::{
    Created, PASSWORD, TestClock, created_identity,
    first_resend::request,
    opened_account::{
        open_after, open_in, published_account, unconfirmed_account, unconfirmed_at_node_1,
        unfinished_in,
    },
    reopened_profile_at,
};
use crate::{
    Profile, ProfileError, ProfileRemoved, UnfinishedState,
    error::{SdkError, TransportError},
    faulty::{Connection, FaultPlan, Faulty, Op, Rule},
    profile::environment::ProfileEnvironment,
    scripted::ScriptedDirectories,
};

/// The files of `directory` with their bytes, without the empty lock file that stays.
fn files_in(directory: &Path) -> Vec<(String, Vec<u8>)> {
    let mut files: Vec<(String, Vec<u8>)> = std::fs::read_dir(directory)
        .unwrap()
        .map(|entry| entry.unwrap())
        .map(|entry| {
            let name = entry.file_name().to_string_lossy().into_owned();
            (name, std::fs::read(entry.path()).unwrap())
        })
        .filter(|(name, _)| name != "profile.db.lock")
        .collect();
    files.sort();
    files
}

/// The names of the records of a creation that drew the ids of `drawn` rows.
fn assert_names_of_a_creation(profile: &Profile, drawn: usize, when: &str) {
    let (ids, others): (Vec<String>, Vec<String>) = profile
        .record_names()
        .into_iter()
        .partition(|name| name.starts_with("prekey.used.v1."));
    assert_eq!(
        others,
        [
            "account.id.v1",
            "device.id.v1",
            "device.state.v1",
            "profile.format",
            "seed.sealed.v1"
        ],
        "{when}"
    );
    assert_eq!(ids.len(), drawn, "{when}: {ids:?}");
}

#[test]
fn a_never_signed_profile_is_removed_whole() {
    let (directory, opened) = open_after(created_identity(), |_| {});
    let unfinished = unfinished_in(opened, &UnfinishedState::NotSigned);
    assert_ne!(
        files_in(directory.path()).len(),
        0,
        "there are files to remove"
    );

    let removed = unfinished.remove_never_signed();

    assert!(
        matches!(removed, Ok(ProfileRemoved::Complete)),
        "{removed:?}"
    );
    assert_eq!(files_in(directory.path()), Vec::new());
    let path = directory.path().join("profile.db");
    drop(ProfileLock::acquire(&path).expect("the lock is free"));
    assert!(
        !Profile::exists_in(&path, &ProfileEnvironment::for_open()).unwrap(),
        "a new account can be made in this folder"
    );
}

/// The exact names of a creation: at once, after a probe that found no node, after the ids of a
/// batch were drawn and nothing was signed, and after each reopen. The profile of the last step
/// is still removed.
#[tokio::test]
async fn the_records_of_a_creation_are_exactly_the_allowed_names() {
    let mut created = created_identity();
    assert_names_of_a_creation(&created.identity.profile, 0, "created");

    let plan = FaultPlan::new([
        Rule::on(Op::Connect(Connection::Directory)).fails(TransportError::TimedOut)
    ]);
    let nobody = Faulty::new(ScriptedDirectories::honest(), plan);
    let failed = created
        .identity
        .publish(&nobody, &request(), &TestClock)
        .await;
    assert_eq!(
        failed.err(),
        Some(SdkError::Transport(TransportError::TimedOut)),
        "no node answers the probe"
    );
    assert_names_of_a_creation(&created.identity.profile, 0, "after a failed probe");

    let (directory, opened) = open_after(created, |profile| {
        let room = profile.check_room_for_publication(3).unwrap();
        drop(profile.draw_first_prekeys(room).unwrap());
        assert_names_of_a_creation(profile, 3, "after a draw that signed nothing");
    });
    drop(opened);
    let path = directory.path().join("profile.db");
    let reopened =
        Profile::open_existing_in(&path, PASSWORD.as_bytes(), &ProfileEnvironment::for_open())
            .unwrap();
    assert_names_of_a_creation(&reopened, 3, "after a reopen");
    drop(reopened);

    let opened = open_in(&directory, None).unwrap();
    let removed = unfinished_in(opened, &UnfinishedState::NotSigned).remove_never_signed();
    assert!(
        matches!(removed, Ok(ProfileRemoved::Complete)),
        "{removed:?}"
    );
    assert_eq!(files_in(directory.path()), Vec::new());
}

/// The refusal of the removal of the profile that `created` left, after `plant` changed it. The
/// removal is asked of the profile itself, which a front end cannot do for these states.
fn refusal_after(created: Created, plant: impl FnOnce(&Profile), state: &str) -> ProfileError {
    let Created {
        directory,
        identity,
        ..
    } = created;
    plant(&identity.profile);
    let before = files_in(directory.path());

    let refused = identity
        .profile
        .remove_never_signed()
        .err()
        .unwrap_or_else(|| panic!("{state}: the profile was removed"));

    assert_eq!(
        files_in(directory.path()),
        before,
        "{state}: a file changed"
    );
    drop(
        ProfileLock::acquire(&directory.path().join("profile.db"))
            .unwrap_or_else(|_| panic!("{state}: the refusal kept the profile open")),
    );
    refused
}

#[tokio::test]
async fn each_state_but_never_signed_is_refused_byte_for_byte() {
    let recovered = |profile: &Profile| profile.plant_record("recovery.made.v1", &[1]);
    let linked = |profile: &Profile| profile.plant_listing_seen_at_activation(2);
    let refusals = [
        (
            "unconfirmed",
            refusal_after(unconfirmed_account().await.0, |_| {}, "unconfirmed"),
        ),
        (
            "confirmed",
            refusal_after(published_account().await, |_| {}, "confirmed"),
        ),
        (
            "recovery",
            refusal_after(created_identity(), recovered, "recovery"),
        ),
        (
            "linked",
            refusal_after(created_identity(), linked, "linked"),
        ),
    ];
    for (state, refused) in refusals {
        assert!(
            matches!(refused, ProfileError::NotNeverSigned),
            "{state}: {refused:?}"
        );
    }

    let damaged = refusal_after(
        created_identity(),
        |profile| profile.plant_record("recovery.made.v1", b"2"),
        "damaged",
    );
    assert!(
        matches!(damaged, ProfileError::StoredRecordMalformed(_)),
        "{damaged:?}"
    );
}

/// The unconfirmed profile that a front end holds is refused through the public entry too.
#[tokio::test]
async fn an_unconfirmed_profile_is_refused_through_the_open_profile() {
    let (created, _connector, _plan) = unconfirmed_account().await;
    let (directory, opened) = open_after(created, |_| {});
    let unfinished = unfinished_in(opened, &unconfirmed_at_node_1());
    let before = files_in(directory.path());

    let refused = unfinished.remove_never_signed();

    assert!(
        matches!(refused, Err(ProfileError::NotNeverSigned)),
        "{refused:?}"
    );
    assert_eq!(files_in(directory.path()), before);
    drop(
        open_in(&directory, None).expect("the profile is closed and still opens with its password"),
    );
}

/// The state is read again at the removal: what the profile said when it opened does not count.
#[test]
fn a_state_that_changed_after_the_open_is_refused() {
    let created = created_identity();
    let (path, seed) = (created.database_path(), created.seed.clone());
    let (directory, opened) = open_after(created, |_| {});
    let unfinished = unfinished_in(opened, &UnfinishedState::NotSigned);
    reopened_profile_at(&path, &seed)
        .unwrap()
        .plant_listing_seen_at_activation(2);
    let before = files_in(directory.path());
    assert!(matches!(
        ProfileLock::acquire(&path),
        Err(LockError::AlreadyHeld)
    ));

    let refused = unfinished.remove_never_signed();

    assert!(
        matches!(refused, Err(ProfileError::NotNeverSigned)),
        "{refused:?}"
    );
    assert_eq!(files_in(directory.path()), before);
}
