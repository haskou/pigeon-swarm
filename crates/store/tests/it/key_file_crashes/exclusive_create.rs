// SPDX-License-Identifier: AGPL-3.0-only
//! The exclusive create of the key file that the order of a creation relies on.

use std::io;
use std::path::Path;

use pigeon_platform::key_files::{
    KeyFileTarget, ReadError, RecordAttemptError, RecordedAttempt, StagingPromotion,
};
use pigeon_platform::keystore::{KeyLocator, PreparedLocator};
use pigeon_platform::profile_lock::ProfileLock;
use pigeon_store::error::{KeyFileError, StoreError};
use pigeon_store::key_files::{FileSystem, KeyFiles, PlatformFiles, SupersededName};

use super::support::{another_wrap_of_kind, profile_directory};
use crate::key_files::{key_file, key_file_path};

/// The real file system, except that every read answers `NotFound`: a key
/// file that appears after the read of a creation, the window the profile
/// lock closes in this process and the exclusive create closes on the disk.
struct ReadMissesEveryFile;

impl FileSystem for ReadMissesEveryFile {
    fn read_bounded(&self, _path: &Path, _max_len: usize) -> Result<Vec<u8>, ReadError> {
        Err(ReadError::NotFound)
    }

    fn write_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        PlatformFiles.write_atomically(target, bytes)
    }

    fn create_new_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        PlatformFiles.create_new_atomically(target, bytes)
    }

    fn remove(&self, target: KeyFileTarget<'_>) -> io::Result<()> {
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
    ) -> Result<RecordedAttempt<'lock>, RecordAttemptError> {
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
        PlatformFiles.record_superseded_name(target, name)
    }
}

/// A key file the read of a creation missed is refused by the exclusive
/// create, `AlreadyExists`, and keeps its bytes.
#[test]
fn a_key_file_the_read_of_a_creation_missed_is_never_overwritten() {
    let (_directory, database) = profile_directory();
    crate::key_files::create(&database, &key_file(0x20), None).unwrap();
    let before = std::fs::read(key_file_path(&database)).unwrap();
    let mut lock = ProfileLock::acquire(&database).unwrap();
    let mut other = key_file(0x20);
    other.root_key = another_wrap_of_kind(0x20);
    let result = KeyFiles::new(&database, &ReadMissesEveryFile)
        .unwrap()
        .create(&mut lock, &other, None);
    assert_eq!(
        result,
        Err(StoreError::KeyFile(KeyFileError::AlreadyExists))
    );
    assert_eq!(std::fs::read(key_file_path(&database)).unwrap(), before);
}
