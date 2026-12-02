// SPDX-License-Identifier: AGPL-3.0-only
//! Activation is bound to the verified linking and to a path that is certainly
//! free: the draft is activated only as the listing lists it, nothing is
//! written for a refusal, and the profile is opened, never created (module
//! documentation of `activate`, "The one entry" and step 1).
//!
//! That an activation after `ReplyOutcome::Sent` and without a `Linked`, or
//! under a device id the caller chose, cannot be asked for at all is a
//! property of the signature (`MemoryDrafter::activate(&Linked, path)`): the
//! seed and the id are read from the `Linked`, so no test can state it.

use crate::identifiers::{DeviceId as SdkDeviceId, NetworkId as SdkNetworkId};
use crate::test_files;
use std::{fs, io};

use pigeon_crypto::device_auth::DeviceAuthKey;
use pigeon_platform::{clock::SystemClock, profile_lock::ProfileLock};
use pigeon_store::{
    error::{KeyFileError, StoreError},
    key_files::PlatformFiles,
};

use super::{
    activation::{
        activate, activate_through, database_path, device, holds_nothing, listed, names, real_stat,
        still_holds_everything,
    },
    drafted, network, seed,
};
use crate::{
    linking::{DeviceDrafter, ProvisionedSeed},
    mailbox_vault::MailboxVault,
    new_device_draft::{
        ActivationError,
        activate::{LinkedFacts, Ports, open_activated},
    },
    profile::ProfileError,
};

fn real_ports() -> Ports<'static> {
    Ports {
        files: &PlatformFiles,
        stat: &real_stat,
    }
}

#[test]
fn a_device_id_the_listing_does_not_give_the_key_is_refused_and_nothing_is_written() {
    let directory = tempfile::tempdir().unwrap();
    let drafted = drafted();
    let seed = seed();
    let facts = LinkedFacts {
        listed_key: None,
        ..listed(&drafted, &seed, device(3))
    };

    let result = drafted
        .drafter
        .activate_in(&facts, &database_path(&directory), &real_ports());

    assert!(matches!(result, Err(ActivationError::NotListed)));
    assert_eq!(names(&directory), Vec::<String>::new());
    assert!(still_holds_everything(&drafted));
}

#[test]
fn a_device_id_the_listing_gives_to_another_key_is_refused_and_nothing_is_written() {
    let directory = tempfile::tempdir().unwrap();
    let drafted = drafted();
    let seed = seed();
    let other = DeviceAuthKey::generate_for_tests()
        .unwrap()
        .public_key()
        .unwrap();
    let facts = LinkedFacts {
        listed_key: Some(other),
        ..listed(&drafted, &seed, device(1))
    };

    let result = drafted
        .drafter
        .activate_in(&facts, &database_path(&directory), &real_ports());

    assert!(matches!(result, Err(ActivationError::NotListed)));
    assert_eq!(names(&directory), Vec::<String>::new());
    assert!(still_holds_everything(&drafted));
}

#[test]
fn the_draft_of_another_drafter_is_refused_and_nothing_is_written() {
    let directory = tempfile::tempdir().unwrap();
    let ours = drafted();
    let theirs = drafted();
    let seed = seed();

    let result = ours.drafter.activate_in(
        &listed(&theirs, &seed, device(3)),
        &database_path(&directory),
        &real_ports(),
    );

    assert!(matches!(result, Err(ActivationError::NotTheLinkedDraft)));
    assert_eq!(names(&directory), Vec::<String>::new());
    assert!(still_holds_everything(&ours));
    assert!(still_holds_everything(&theirs));
}

#[test]
fn a_draft_that_a_second_draft_replaced_is_refused() {
    let directory = tempfile::tempdir().unwrap();
    let first = drafted();
    let seed = seed();
    let second = { first.drafter.draft(&ProvisionedSeed::new(&seed)).unwrap() };

    let result = first.drafter.activate_in(
        &listed(&first, &seed, device(3)),
        &database_path(&directory),
        &real_ports(),
    );

    assert!(matches!(result, Err(ActivationError::NotTheLinkedDraft)));
    assert_eq!(names(&directory), Vec::<String>::new());
    drop(second);
}

#[test]
fn a_listed_draft_is_activated_under_the_listed_id() {
    let directory = tempfile::tempdir().unwrap();
    let drafted = drafted();
    let seed = seed();

    let profile = drafted
        .drafter
        .activate_in(
            &listed(&drafted, &seed, device(5)),
            &database_path(&directory),
            &real_ports(),
        )
        .unwrap();

    assert_eq!(profile.device_id(), SdkDeviceId::from_crypto(device(5)));
}

#[test]
fn a_directory_at_the_database_path_is_refused_and_the_key_file_stays() {
    let directory = tempfile::tempdir().unwrap();
    let database = database_path(&directory);
    test_files::create_dir(&database).unwrap();
    let key_file = super::activation::key_file_path(&database);
    test_files::write(&key_file, b"the only key file").unwrap();
    let drafted = drafted();

    let result = activate(&drafted, &database);

    assert!(matches!(result, Err(ActivationError::AlreadyExists)));
    assert_eq!(fs::read(&key_file).unwrap(), b"the only key file");
    assert!(still_holds_everything(&drafted));
}

#[test]
fn a_database_path_that_cannot_be_inspected_is_refused_and_the_key_file_stays() {
    let directory = tempfile::tempdir().unwrap();
    let database = database_path(&directory);
    let key_file = super::activation::key_file_path(&database);
    test_files::write(&key_file, b"the only key file").unwrap();
    let drafted = drafted();

    let result = activate_through(
        &drafted,
        &database,
        &Ports {
            files: &PlatformFiles,
            stat: &|_| Err(io::Error::from(io::ErrorKind::PermissionDenied)),
        },
    );

    assert!(matches!(
        result,
        Err(ActivationError::Step(StoreError::Io(
            io::ErrorKind::PermissionDenied
        )))
    ));
    assert_eq!(fs::read(&key_file).unwrap(), b"the only key file");
    assert!(still_holds_everything(&drafted));
}

#[test]
fn a_profile_that_is_gone_before_the_open_is_not_created_again() {
    let directory = tempfile::tempdir().unwrap();
    let database = database_path(&directory);
    let seed = seed();
    let drafted = drafted();

    let facts = listed(&drafted, &seed, device(3));
    let result = {
        open_activated(
            &database,
            crate::test_seed::NEW_DEVICE_PASSWORD,
            &facts,
            ProfileLock::acquire(&database).unwrap(),
        )
    };

    assert!(matches!(
        result,
        Err(ActivationError::NotOpened(ProfileError::Store(
            StoreError::KeyFile(KeyFileError::NoProfile)
        )))
    ));
    assert_eq!(names(&directory), Vec::<String>::new());
}

#[test]
fn a_profile_with_another_device_id_than_the_listing_is_not_returned() {
    let directory = tempfile::tempdir().unwrap();
    let database = database_path(&directory);
    let seed = seed();
    let drafted = drafted();
    drop(activate(&drafted, &database).unwrap());

    let result = {
        open_activated(
            &database,
            crate::test_seed::NEW_DEVICE_PASSWORD,
            &listed(&drafted, &seed, device(4)),
            ProfileLock::acquire(&database).unwrap(),
        )
    };

    assert!(matches!(
        result,
        Err(ActivationError::NotOpened(ProfileError::DeviceIdMismatch))
    ));
}

#[test]
fn the_drafter_holds_no_password_after_a_successful_activation() {
    let directory = tempfile::tempdir().unwrap();
    let drafted = drafted();
    assert!(drafted.drafter.holds_password());

    drop(activate(&drafted, &database_path(&directory)).unwrap());

    assert!(!drafted.drafter.holds_password());
    assert!(holds_nothing(&drafted));
}

#[test]
fn a_refused_activation_keeps_the_password_for_a_retry() {
    let directory = tempfile::tempdir().unwrap();
    let drafted = drafted();
    let seed = seed();
    let facts = LinkedFacts {
        listed_key: None,
        ..listed(&drafted, &seed, device(3))
    };
    drafted
        .draft
        .mailboxes()
        .create(&SdkNetworkId::from_proto(network(b"public")), &SystemClock)
        .unwrap();

    let refused = drafted
        .drafter
        .activate_in(&facts, &database_path(&directory), &real_ports());

    assert!(matches!(refused, Err(ActivationError::NotListed)));
    assert!(drafted.drafter.holds_password());
    assert!(activate(&drafted, &database_path(&directory)).is_ok());
}
