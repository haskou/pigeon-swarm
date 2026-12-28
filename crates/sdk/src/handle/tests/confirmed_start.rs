// SPDX-License-Identifier: AGPL-3.0-only
//! The start of a session over a profile whose first publication is confirmed
//! (`Handle::spawn_confirmed`): the profile opened elsewhere moves into the owner thread once, and
//! a failed start frees its lock before the error arrives (ADR 0028 section 2.9, "Spawn errors").

use std::sync::Arc;

use pigeon_platform::clock::SystemClock;

use super::{
    fixture::{Home, PASSWORD, within},
    net::{Net, Script},
};
use crate::{
    ConfirmedProfile, OpenedAccount, Profile, ProfileError,
    error::SdkError,
    handle::{Handle, HandleError, HandleLimits},
    new_device_draft::ProfileEnvironment,
    profile::test_mailboxes::damage_the_stored_seed,
};

/// The profile of `home`, a linked one (its listing was seen at activation) and so confirmed, as
/// the open of a front end gives it.
fn confirmed_profile(home: &Home) -> ConfirmedProfile {
    let profile = (home.opener())().unwrap();
    profile.plant_listing_seen_at_activation(2);
    drop(profile);
    match OpenedAccount::open_in(
        &home.path(),
        PASSWORD,
        &ProfileEnvironment::for_open(),
        None,
    )
    .unwrap()
    {
        OpenedAccount::Confirmed(confirmed) => confirmed,
        OpenedAccount::Unfinished(_) | OpenedAccount::RestoreKeysNotPublished => {
            panic!("a profile with a seen listing is confirmed")
        }
    }
}

#[tokio::test]
async fn a_confirmed_profile_starts_a_session_and_the_close_frees_its_lock() {
    within(async {
        let home = Home::new();
        let confirmed = confirmed_profile(&home);

        let handle = Handle::spawn_confirmed(
            HandleLimits::default(),
            Arc::new(SystemClock),
            Net(Script::new()),
            confirmed,
        )
        .await
        .expect("a confirmed profile starts");
        assert!(
            matches!(home.open_here().err(), Some(ProfileError::AlreadyOpen)),
            "the owner thread holds the lock while the session runs"
        );
        handle.close().await.unwrap();

        drop(home.reopened().await);
    })
    .await;
}

#[tokio::test]
async fn a_start_that_fails_frees_the_lock_before_its_error_arrives() {
    within(async {
        let home = Home::new();
        let confirmed = confirmed_profile(&home);
        // A second handle of the file, which tests may hold, damages the seed that the messenger
        // reads once the owner thread has the profile.
        let other = Profile::sharing_the_file(|| {
            Profile::open_existing_in(&home.path(), PASSWORD, &ProfileEnvironment::for_open())
        })
        .unwrap();
        damage_the_stored_seed(&other);
        drop(other);

        let spawned = Handle::spawn_confirmed(
            HandleLimits::default(),
            Arc::new(SystemClock),
            Net(Script::new()),
            confirmed,
        )
        .await;

        assert!(matches!(
            spawned.err(),
            Some(HandleError::Sdk(SdkError::SeedUnreadable))
        ));
        assert!(
            !matches!(home.open_here().err(), Some(ProfileError::AlreadyOpen)),
            "the file lock is free when the error arrives"
        );
    })
    .await;
}
