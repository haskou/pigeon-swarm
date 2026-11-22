// SPDX-License-Identifier: AGPL-3.0-only
//! A stray T1 locator is listed first (SL-HOLD-PS843-r2 4/6 D1 to D14).

use super::support::keys::locator_path;
use super::support::stray_fixtures::{
    Entries, SUPERSEDED, T2Profile, list_bytes, list_path, listed, plant_t1_locator, t1_name,
};
use pigeon_platform::key_files::{
    AttemptOrigin, KeyFileTarget, ReadError, RecordAttemptError, SiblingFile, StagingPromotion,
    TargetRole,
};
use pigeon_platform::keystore::{KeyLocator, PreparedLocator};
use pigeon_store::error::{KeyFileError, StoreError};
use pigeon_store::key_files::{FileSystem, PlatformFiles, SupersededName};
use std::cell::RefCell;
use std::io;
use std::path::{Path, PathBuf};

/// The real file system that watches the T1 stray path (card PS-843): at the
/// record of a superseded name it notes whether the locator of kind `0x10` is still
/// there, at the removal of that locator the entries listed then; it can fail the
/// record (`Io`) or the removal of one locator kind.
struct Watching {
    database: PathBuf,
    record_fails: bool,
    removal_fails_for: Option<u8>,
    locator_there_at_record: RefCell<Vec<bool>>,
    listed_at_t1_removal: RefCell<Vec<Entries>>,
}

impl Watching {
    fn new(database: &Path) -> Self {
        Self {
            database: database.to_path_buf(),
            record_fails: false,
            removal_fails_for: None,
            locator_there_at_record: RefCell::new(Vec::new()),
            listed_at_t1_removal: RefCell::new(Vec::new()),
        }
    }
}

impl FileSystem for Watching {
    fn read_bounded(&self, path: &Path, max_len: usize) -> Result<Vec<u8>, ReadError> {
        PlatformFiles.read_bounded(path, max_len)
    }

    fn write_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        PlatformFiles.write_atomically(target, bytes)
    }

    fn create_new_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        PlatformFiles.create_new_atomically(target, bytes)
    }

    fn remove(&self, target: KeyFileTarget<'_>) -> io::Result<()> {
        if target.role() == TargetRole::Sibling(SiblingFile::Locator(0x10)) {
            self.listed_at_t1_removal
                .borrow_mut()
                .push(listed(&self.database));
        }
        if let Some(kind) = self.removal_fails_for
            && target.role() == TargetRole::Sibling(SiblingFile::Locator(kind))
        {
            return Err(io::Error::other("read-only file system"));
        }
        PlatformFiles.remove(target)
    }

    fn is_owner_only(&self, path: &Path) -> io::Result<bool> {
        PlatformFiles.is_owner_only(path)
    }

    fn restrict_to_owner(&self, path: &Path) -> io::Result<()> {
        PlatformFiles.restrict_to_owner(path)
    }

    fn promote_staging(&self, promotion: StagingPromotion<'_>) -> io::Result<()> {
        PlatformFiles.promote_staging(promotion)
    }

    fn record_attempt<'lock>(
        &self,
        target: KeyFileTarget<'lock>,
        prepared: PreparedLocator,
    ) -> Result<pigeon_platform::key_files::RecordedAttempt<'lock>, RecordAttemptError> {
        PlatformFiles.record_attempt(target, prepared)
    }

    fn retire_attempts(&self, target: KeyFileTarget<'_>, names: &[KeyLocator]) -> io::Result<()> {
        PlatformFiles.retire_attempts(target, names)
    }

    fn record_superseded_name(
        &self,
        target: KeyFileTarget<'_>,
        name: SupersededName,
    ) -> Result<(), RecordAttemptError> {
        self.locator_there_at_record
            .borrow_mut()
            .push(locator_path(&self.database, 0x10).exists());
        if self.record_fails {
            return Err(RecordAttemptError::Io(io::ErrorKind::Other));
        }
        PlatformFiles.record_superseded_name(target, name)
    }
}

/// D1, mutant n2: a canonical stray of a T2 profile is listed with origin `0x02`,
/// its payload exactly, and then its file goes.
#[test]
fn a_stray_t1_locator_is_listed_as_superseded_and_then_its_file_goes() {
    let profile = T2Profile::new();
    plant_t1_locator(&profile.database, &t1_name(1));

    profile.remove_strays(&PlatformFiles).unwrap();

    assert_eq!(listed(&profile.database), [(SUPERSEDED, t1_name(1))]);
    assert!(!locator_path(&profile.database, 0x10).exists());
}

/// D2, mutant n1: the locator of kind `0x10` is still there when its name is
/// recorded, and the list holds the name when that locator is removed.
#[test]
fn the_name_is_listed_while_the_stray_locator_is_still_there() {
    let profile = T2Profile::new();
    plant_t1_locator(&profile.database, &t1_name(1));
    let watching = Watching::new(&profile.database);

    profile.remove_strays(&watching).unwrap();

    assert_eq!(*watching.locator_there_at_record.borrow(), [true]);
    assert_eq!(
        *watching.listed_at_t1_removal.borrow(),
        [vec![(SUPERSEDED, t1_name(1))]]
    );
}

/// D3, mutant n1: a name that cannot be listed (the record fails, the list is
/// full, the list is malformed) keeps its locator byte-identical and the list
/// byte-equal, and the error is that of the listing.
#[test]
fn a_stray_whose_name_cannot_be_listed_keeps_its_locator() {
    let profile = T2Profile::new();
    plant_t1_locator(&profile.database, &t1_name(1));
    let locator_before = std::fs::read(locator_path(&profile.database, 0x10)).unwrap();
    let failing = Watching {
        record_fails: true,
        ..Watching::new(&profile.database)
    };
    assert_eq!(
        profile.remove_strays(&failing),
        Err(StoreError::Io(io::ErrorKind::Other))
    );
    assert!(!list_path(&profile.database).exists());
    assert!(failing.listed_at_t1_removal.borrow().is_empty());

    let full = list_bytes(&(10..18).map(|byte| (1, t1_name(byte))).collect::<Vec<_>>());
    let malformed = [1, 2, 1, 0, 1, b'a', 1, 0, 1, b'a'].to_vec();
    for (list, expected) in [
        (full, StoreError::KeyFile(KeyFileError::AttemptListFull)),
        (
            malformed,
            StoreError::KeyFile(KeyFileError::AttemptListMalformed),
        ),
    ] {
        crate::test_files::write(list_path(&profile.database), &list).unwrap();

        assert_eq!(profile.remove_strays(&PlatformFiles), Err(expected));

        assert_eq!(
            std::fs::read(locator_path(&profile.database, 0x10)).unwrap(),
            locator_before
        );
        assert_eq!(std::fs::read(list_path(&profile.database)).unwrap(), list);
    }
}

/// D4, mutant n25: a stray T1 locator that cannot be listed does not stop the
/// removal of the hardware strays.
#[test]
fn a_stray_that_cannot_be_listed_still_lets_the_other_strays_go() {
    let profile = T2Profile::new();
    plant_t1_locator(&profile.database, &t1_name(1));
    for kind in [0x01, 0x04] {
        crate::test_files::write(locator_path(&profile.database, kind), b"left by a crash")
            .unwrap();
    }
    let failing = Watching {
        record_fails: true,
        ..Watching::new(&profile.database)
    };

    assert!(profile.remove_strays(&failing).is_err());

    assert!(!locator_path(&profile.database, 0x01).exists());
    assert!(!locator_path(&profile.database, 0x04).exists());
    assert!(locator_path(&profile.database, 0x10).exists());
}

/// D5, mutant n25: a hardware stray that cannot be removed still lets the T1 name
/// be listed and its file go, and the other hardware strays go too; the failure is
/// returned after the last.
#[test]
fn a_failed_hardware_locator_removal_still_lists_the_t1_name() {
    let profile = T2Profile::new();
    plant_t1_locator(&profile.database, &t1_name(1));
    for kind in [0x01, 0x02, 0x04] {
        crate::test_files::write(locator_path(&profile.database, kind), b"left by a crash")
            .unwrap();
    }
    let failing = Watching {
        removal_fails_for: Some(0x01),
        ..Watching::new(&profile.database)
    };

    assert!(matches!(
        profile.remove_strays(&failing),
        Err(StoreError::Io(_))
    ));

    assert_eq!(listed(&profile.database), [(SUPERSEDED, t1_name(1))]);
    assert!(!locator_path(&profile.database, 0x10).exists());
    assert!(locator_path(&profile.database, 0x01).exists());
    assert!(!locator_path(&profile.database, 0x02).exists());
    assert!(!locator_path(&profile.database, 0x04).exists());
}

/// D6, mutant n6: a stray already listed with `0x02` is not written again and its
/// file goes; one listed with `0x01` (a set-up whose drop failed) becomes `0x02`
/// in the same place.
#[test]
fn a_stray_already_listed_is_not_written_again_and_its_file_goes() {
    let profile = T2Profile::new();
    let before = list_bytes(&[(1, t1_name(7)), (2, t1_name(1))]);
    crate::test_files::write(list_path(&profile.database), &before).unwrap();
    plant_t1_locator(&profile.database, &t1_name(1));

    profile.remove_strays(&PlatformFiles).unwrap();

    assert_eq!(std::fs::read(list_path(&profile.database)).unwrap(), before);
    assert!(!locator_path(&profile.database, 0x10).exists());

    let attempt_first = list_bytes(&[(1, t1_name(1)), (1, t1_name(7))]);
    crate::test_files::write(list_path(&profile.database), attempt_first).unwrap();
    plant_t1_locator(&profile.database, &t1_name(1));

    profile.remove_strays(&PlatformFiles).unwrap();

    assert_eq!(
        listed(&profile.database),
        [
            (SUPERSEDED, t1_name(1)),
            (AttemptOrigin::Attempt, t1_name(7))
        ]
    );
    assert!(!locator_path(&profile.database, 0x10).exists());
}
