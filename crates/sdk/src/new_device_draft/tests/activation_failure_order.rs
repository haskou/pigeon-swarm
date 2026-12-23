// SPDX-License-Identifier: AGPL-3.0-only
//! What a failing file system leaves of an activation, step by step, and the
//! order of its last steps: the cleanup after each failed step, the promotion
//! as the last and durable step, and the key file made before it. Real
//! profiles, real key files, real `SQLCipher` databases; the file system
//! fails one operation and passes the rest to the real one.

use crate::identifiers::{DeviceId as SdkDeviceId, NetworkId as SdkNetworkId};
use std::io;

use pigeon_platform::{
    clock::SystemClock,
    key_files::{KeyFileTarget, SiblingFile, StagingPromotion, TargetRole},
};
use pigeon_store::{
    error::{KeyFileError, MailboxError, StoreError},
    key_files::{FileSystem as _, PlatformFiles},
};
use pigeon_test_support::files;

use super::{
    Drafted,
    activation::{
        DEVICE, Failing, Promotion, activate, activate_through, activate_with, database_path,
        device, holds_nothing, names, still_holds_everything, with_mailboxes,
    },
    drafted,
};
use crate::{
    error::StoreCause,
    mailbox_vault::MailboxVault as _,
    new_device_draft::{ActivationError, activate::Ports, secrets::locked},
    profile::{Profile, environment::ProfileEnvironment},
    test_file_system::{FileOverrides, Forwarding},
    test_network::network,
    test_support::seed::NEW_DEVICE_PASSWORD as PASSWORD,
};

#[test]
fn a_database_that_cannot_be_created_leaves_nothing_and_the_draft_intact() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("missing").join("profile.db");
    let drafted = drafted();

    let result = activate(&drafted, &database);

    assert!(matches!(result, Err(ActivationError::Step(_))));
    assert!(names(&directory).iter().all(|name| name == "missing"));
    assert!(still_holds_everything(&drafted));
}

/// Removes an item the staging step needs, activates, and checks the cleanup:
/// the error names the step, the directory is empty again, the draft is
/// intact.
fn failing_at(drafted: &Drafted, expected: fn(&StoreError) -> bool) {
    let directory = tempfile::tempdir().unwrap();
    let database = database_path(&directory);

    let result = activate(drafted, &database);

    match result {
        Err(ActivationError::Step(StoreCause(error))) => assert!(expected(&error), "{error:?}"),
        Err(other) => panic!("another error: {other:?}"),
        Ok(_) => panic!("activated"),
    }
    assert_eq!(names(&directory), Vec::<String>::new());
}

#[test]
fn a_root_key_that_is_gone_fails_the_staging_step_and_cleans_up() {
    let drafted = drafted();
    locked(&drafted.items).erase_root_key();

    failing_at(&drafted, |error| {
        matches!(error, StoreError::KeyFile(KeyFileError::NoProfile))
    });

    assert!(locked(&drafted.items).device_key.is_some());
}

#[test]
fn a_device_key_that_is_gone_is_not_activated_and_nothing_is_written() {
    let directory = tempfile::tempdir().unwrap();
    let drafted = drafted();
    locked(&drafted.items).erase_device_key();

    let result = activate(&drafted, &database_path(&directory));

    assert!(matches!(result, Err(ActivationError::Erased)));
    assert_eq!(names(&directory), Vec::<String>::new());
}

#[test]
fn a_mailbox_that_does_not_open_fails_the_mailbox_step_and_cleans_up() {
    let ours = drafted();
    let theirs = drafted();
    let public = network(b"public");
    theirs
        .draft
        .mailboxes()
        .vault()
        .create(&SdkNetworkId::from_proto(public.clone()), &SystemClock)
        .unwrap();
    let foreign = locked(&theirs.items).mailboxes.remove(&public).unwrap();
    locked(&ours.items).mailboxes.insert(public, foreign);

    failing_at(&ours, |error| {
        matches!(
            error,
            StoreError::Mailbox(MailboxError::MailboxKeyDoesNotOpen)
        )
    });

    assert!(still_holds_everything(&ours));
}

#[test]
fn a_wrapped_root_key_that_is_gone_fails_the_key_file_step_and_cleans_up() {
    let drafted = drafted();
    locked(&drafted.items).wrapped_root_key = None;

    failing_at(&drafted, |error| {
        matches!(error, StoreError::KeyFile(KeyFileError::NoProfile))
    });
}

#[test]
fn a_key_file_that_cannot_be_created_leaves_nothing_and_a_retry_succeeds() {
    let directory = tempfile::tempdir().unwrap();
    let database = database_path(&directory);
    let drafted = with_mailboxes();
    let failing = Forwarding(Failing {
        create_new: Some(io::ErrorKind::PermissionDenied),
        promote: Promotion::Real,
    });

    let failed = activate_with(&drafted, &database, &failing);

    assert!(matches!(failed, Err(ActivationError::Step(_))));
    assert_eq!(names(&directory), Vec::<String>::new());
    assert!(still_holds_everything(&drafted));
    assert!(activate(&drafted, &database).is_ok());
}

#[test]
fn a_rename_that_fails_removes_the_key_file_and_the_staging_file() {
    let directory = tempfile::tempdir().unwrap();
    let database = database_path(&directory);
    // A directory at the database path that the stat does not see (it appears
    // between the stat and the rename): the rename onto it fails after the
    // staging database and the key file are made.
    files::create_dir(&database).unwrap();
    let drafted = drafted();

    let result = activate_through(
        &drafted,
        &database,
        &Ports {
            files: &PlatformFiles,
            stat: &|_| Err(io::Error::from(io::ErrorKind::NotFound)),
        },
    );

    assert!(matches!(result, Err(ActivationError::Step(_))));
    assert_eq!(names(&directory), vec!["profile.db".to_owned()]);
    assert!(still_holds_everything(&drafted));
}

/// Case 16: a promotion that fails before the rename fails the activation with
/// no profile and no file left; the same draft then activates on the real
/// files, so the state of a complete staging file and a key file with no
/// database is never left behind.
#[test]
fn an_activation_whose_promotion_fails_returns_no_profile_and_leaves_no_file() {
    let directory = tempfile::tempdir().unwrap();
    let database = database_path(&directory);
    let drafted = with_mailboxes();
    let failing = Forwarding(Failing {
        create_new: None,
        promote: Promotion::FailsBefore(io::ErrorKind::PermissionDenied),
    });

    let failed = activate_with(&drafted, &database, &failing);

    assert!(
        matches!(
            failed,
            Err(ActivationError::Step(StoreCause(StoreError::Io(
                io::ErrorKind::PermissionDenied
            ))))
        ),
        "{:?}",
        failed.err()
    );
    assert_eq!(names(&directory), Vec::<String>::new());
    assert!(still_holds_everything(&drafted));
    let profile = activate(&drafted, &database).unwrap();
    assert_eq!(
        profile.device_id(),
        SdkDeviceId::from_crypto(device(DEVICE))
    );
}

/// Case 17 (ADR 0025 R19): a sync that fails after the rename leaves the profile of a listed
/// device, renamed into place with its key file: the activation is `WrittenUnsynced`, the draft
/// is erased, the wipe removes nothing, and the profile opens at the listed device id.
#[test]
fn an_activation_whose_directory_sync_fails_is_written_unsynced_and_erases_the_draft() {
    let directory = tempfile::tempdir().unwrap();
    let database = database_path(&directory);
    let drafted = drafted();
    let failing = Forwarding(Failing {
        create_new: None,
        promote: Promotion::FailsAfterTheRename,
    });

    let failed = activate_with(&drafted, &database, &failing);

    assert!(
        matches!(
            failed,
            Err(ActivationError::WrittenUnsynced(StoreCause(
                StoreError::Io(io::ErrorKind::InvalidInput)
            )))
        ),
        "{:?}",
        failed.err()
    );
    assert!(holds_nothing(&drafted));
    assert!(!drafted.drafter.holds_password());
    let Drafted {
        drafter,
        draft,
        items: _items,
    } = drafted;
    let report = drafter.wipe(draft);
    assert!(report.is_empty(), "{report:?}");
    assert_eq!(names(&directory), ["profile.db", "profile.db.rootkey"]);
    let opened = Profile::open_or_create_as_device_in(
        &database,
        PASSWORD.as_bytes(),
        super::SEED_TEXT,
        SdkDeviceId::from_crypto(device(DEVICE)),
        &ProfileEnvironment::for_open(),
    )
    .unwrap();
    assert_eq!(opened.device_id(), SdkDeviceId::from_crypto(device(DEVICE)));
}

/// A step of the activation that [`RecordingOrder`] records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Recorded {
    /// The exclusive create of the key file.
    KeyFileCreated,
    /// The promotion of the staging database.
    Promoted,
}

/// The real file system that records the create of the key file and the
/// promotion, in order, and at the promotion whether the activation still
/// holds the draft. The activation holds the lock of the draft from its checks
/// to the erase (`activate_in`), so the double cannot read the draft there
/// without a deadlock; a lock that is still held at the promotion is the draft
/// not yet erased, since the erase runs under that same lock after the last
/// write.
struct RecordingOrder<'drafted> {
    drafted: &'drafted Drafted,
    recorded: std::cell::RefCell<Vec<Recorded>>,
    draft_held_at_the_promotion: std::cell::Cell<Option<bool>>,
}

impl<'drafted> RecordingOrder<'drafted> {
    fn of(drafted: &'drafted Drafted) -> Forwarding<Self> {
        Forwarding(Self {
            drafted,
            recorded: std::cell::RefCell::new(Vec::new()),
            draft_held_at_the_promotion: std::cell::Cell::new(None),
        })
    }
}

impl FileOverrides for RecordingOrder<'_> {
    fn create_new_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        if target.role() == TargetRole::Sibling(SiblingFile::KeyFile) {
            self.recorded.borrow_mut().push(Recorded::KeyFileCreated);
        }
        PlatformFiles.create_new_atomically(target, bytes)
    }

    fn promote_staging(&self, promotion: StagingPromotion<'_>) -> io::Result<()> {
        self.recorded.borrow_mut().push(Recorded::Promoted);
        let held = matches!(
            self.drafted.items.try_lock(),
            Err(std::sync::TryLockError::WouldBlock)
        );
        self.draft_held_at_the_promotion.set(Some(held));
        PlatformFiles.promote_staging(promotion)
    }
}

/// Case 18: the activation promotes once, while it still holds the draft, and
/// erases the draft only after that.
#[test]
fn an_activation_promotes_once_and_only_then_erases_the_draft() {
    let directory = tempfile::tempdir().unwrap();
    let database = database_path(&directory);
    let drafted = drafted();
    let recording = RecordingOrder::of(&drafted);

    activate_with(&drafted, &database, &recording).unwrap();

    let promotions = recording
        .recorded
        .borrow()
        .iter()
        .filter(|step| **step == Recorded::Promoted)
        .count();
    assert_eq!(promotions, 1);
    assert_eq!(recording.draft_held_at_the_promotion.get(), Some(true));
    assert!(holds_nothing(&drafted));
}

/// Case 19 (mutant M11: the promotion before the key file): the key file is
/// created before the staging database is promoted, so a power loss between
/// the two leaves no database without a key file.
#[test]
fn an_activation_creates_the_key_file_before_it_promotes_the_staging_database() {
    let directory = tempfile::tempdir().unwrap();
    let database = database_path(&directory);
    let drafted = drafted();
    let recording = RecordingOrder::of(&drafted);

    activate_with(&drafted, &database, &recording).unwrap();

    assert_eq!(
        *recording.recorded.borrow(),
        [Recorded::KeyFileCreated, Recorded::Promoted]
    );
}
