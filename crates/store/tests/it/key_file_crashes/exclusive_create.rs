// SPDX-License-Identifier: AGPL-3.0-only
//! The exclusive create of the key file that the order of a creation relies on.

use crate::file_doubles::{FileOverrides, forward_file_system};
use std::path::Path;

use pigeon_platform::key_files::ReadError;
use pigeon_platform::profile_lock::ProfileLock;
use pigeon_store::error::{KeyFileError, StoreError};
use pigeon_store::key_files::KeyFiles;

use super::support::{another_wrap_of_kind, profile_directory};
use crate::key_files::{key_file, key_file_path};
use pigeon_key_protection_charter::KeyProtectionCharter;

/// The real file system, except that every read answers `NotFound`: a key
/// file that appears after the read of a creation, the window the profile
/// lock closes in this process and the exclusive create closes on the disk.
struct ReadMissesEveryFile;

impl FileOverrides for ReadMissesEveryFile {
    fn read_bounded(&self, _path: &Path, _max_len: usize) -> Result<Vec<u8>, ReadError> {
        Err(ReadError::NotFound)
    }
}

forward_file_system!(ReadMissesEveryFile);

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
        .create(&mut lock, &other, None, &KeyProtectionCharter::mint());
    assert_eq!(
        result,
        Err(StoreError::KeyFile(KeyFileError::AlreadyExists))
    );
    assert_eq!(std::fs::read(key_file_path(&database)).unwrap(), before);
}
