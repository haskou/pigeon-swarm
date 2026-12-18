// SPDX-License-Identifier: AGPL-3.0-only
//! The fixtures of the stray T1 locator tests: the superseded list, its readers and a real T2 profile.

use super::hardware_profile::unlocked_kind_of;
use super::keys::{locator_path, real_keys};
use pigeon_crypto::kdf::cost::test_cost;
use pigeon_crypto::local_protection::UnlockedKind;
use pigeon_key_protection_charter::KeyProtectionCharter;
use pigeon_platform::key_files::{AttemptList, AttemptOrigin};
use pigeon_platform::profile_lock::ProfileLock;
use pigeon_store::error::StoreError;
use pigeon_store::key_files::{FileSystem, KeyFile, KeyFiles, PlatformFiles};
use std::path::{Path, PathBuf};

/// The origin byte `0x02` of a superseded name.
pub(crate) const SUPERSEDED: AttemptOrigin = AttemptOrigin::SupersededLiveName;

/// The name of a T1 item: the payload of a locator of kind `0x10`.
pub(crate) fn t1_name(byte: u8) -> Vec<u8> {
    vec![byte; 160]
}

/// Writes a canonical locator of kind `0x10` naming `name` (version 1, kind byte),
/// as a crash in a kind change or a creation leaves it.
pub(crate) fn plant_t1_locator(database: &Path, name: &[u8]) {
    let mut bytes = vec![1, 0x10];
    bytes.extend_from_slice(name);
    pigeon_test_support::files::write(locator_path(database, 0x10), bytes).unwrap();
}

/// `<db>.t1-attempts`.
pub(crate) fn list_path(database: &Path) -> PathBuf {
    let mut name = database.as_os_str().to_owned();
    name.push(".t1-attempts");
    PathBuf::from(name)
}

/// The `(origin, name)` entries of a list, in order.
pub(crate) type Entries = Vec<(AttemptOrigin, Vec<u8>)>;

/// The `(origin, name)` entries of the list of `database`; empty when there is
/// no list.
pub(crate) fn listed(database: &Path) -> Entries {
    let Ok(bytes) = std::fs::read(list_path(database)) else {
        return Vec::new();
    };
    AttemptList::decode(&bytes)
        .unwrap()
        .entries()
        .iter()
        .map(|entry| (entry.origin(), entry.name().bytes().to_vec()))
        .collect()
}

/// The canonical bytes of a list of `(origin, name)` entries (layout v1 of ADR
/// 0008 section 2.10), to plant one.
pub(crate) fn list_bytes(entries: &[(u8, Vec<u8>)]) -> Vec<u8> {
    let mut bytes = vec![1, u8::try_from(entries.len()).unwrap()];
    for (origin, name) in entries {
        bytes.push(*origin);
        bytes.extend_from_slice(&u16::try_from(name.len()).unwrap().to_be_bytes());
        bytes.extend_from_slice(name);
    }
    bytes
}

/// A T2 profile (real Argon2id) at `profile.db` in a new directory, with the token
/// of a real unlock of its key file.
pub(crate) struct T2Profile {
    pub(crate) _directory: tempfile::TempDir,
    pub(crate) database: PathBuf,
    pub(crate) key_file: KeyFile,
    pub(crate) token: UnlockedKind,
}

impl T2Profile {
    pub(crate) fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("profile.db");
        let (_, _, key_file) = real_keys();
        let mut lock = ProfileLock::acquire(&database).unwrap();
        KeyFiles::with_kdf_cost(&database, &PlatformFiles, test_cost::policy())
            .unwrap()
            .create(&mut lock, &key_file, None, &KeyProtectionCharter::mint())
            .unwrap();
        let token = unlocked_kind_of(&key_file);
        Self {
            _directory: directory,
            database,
            key_file,
            token,
        }
    }

    /// `remove_other_locators` through `files`, with the token of the real unlock.
    pub(crate) fn remove_strays(&self, files: &dyn FileSystem) -> Result<(), StoreError> {
        let mut lock = ProfileLock::acquire(&self.database).unwrap();
        KeyFiles::with_kdf_cost(&self.database, files, test_cost::policy())
            .unwrap()
            .remove_other_locators(&mut lock, self.token)
    }
}
