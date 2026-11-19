// SPDX-License-Identifier: AGPL-3.0-only
//! The file system that counts the operations, and the unlock token and key file of a real hardware profile.

use crate::shared::with_environment;
use pigeon_crypto::kdf::RamPolicy;
use pigeon_crypto::local_protection::database_key::WrappedDatabaseKey;
use pigeon_crypto::local_protection::{UnlockedKind, WrappedRootKey, unlock_password_only};
use pigeon_crypto::password::Password;
use pigeon_platform::key_files::{KeyFileTarget, ReadError, StagingPromotion};
use pigeon_store::key_files::{FileSystem, KeyFile, PlatformFiles};
use std::cell::Cell;
use std::io;
use std::path::Path;

/// The real file system, counting the removals (card PS-247) and every
/// operation, reads included (card PS-862).
#[derive(Default)]
pub(crate) struct CountingFiles {
    pub(crate) removals: Cell<usize>,
    pub(crate) operations: Cell<usize>,
}

impl CountingFiles {
    pub(crate) fn count(&self) {
        self.operations.set(self.operations.get() + 1);
    }
}

impl FileSystem for CountingFiles {
    fn read_bounded(&self, path: &Path, max_len: usize) -> Result<Vec<u8>, ReadError> {
        self.count();
        PlatformFiles.read_bounded(path, max_len)
    }

    fn write_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        self.count();
        PlatformFiles.write_atomically(target, bytes)
    }

    fn create_new_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        self.count();
        PlatformFiles.create_new_atomically(target, bytes)
    }

    fn remove(&self, target: KeyFileTarget<'_>) -> io::Result<()> {
        self.count();
        self.removals.set(self.removals.get() + 1);
        PlatformFiles.remove(target)
    }

    fn is_owner_only(&self, path: &Path) -> io::Result<bool> {
        self.count();
        PlatformFiles.is_owner_only(path)
    }

    fn restrict_to_owner(&self, path: &Path) -> io::Result<()> {
        self.count();
        PlatformFiles.restrict_to_owner(path)
    }

    fn promote_staging(&self, promotion: StagingPromotion<'_>) -> io::Result<()> {
        self.count();
        PlatformFiles.promote_staging(promotion)
    }

    fn record_attempt<'lock>(
        &self,
        target: pigeon_platform::key_files::KeyFileTarget<'lock>,
        prepared: pigeon_platform::keystore::PreparedLocator,
    ) -> Result<
        pigeon_platform::key_files::RecordedAttempt<'lock>,
        pigeon_platform::key_files::RecordAttemptError,
    > {
        PlatformFiles.record_attempt(target, prepared)
    }

    fn retire_attempts(
        &self,
        target: pigeon_platform::key_files::KeyFileTarget<'_>,
        names: &[pigeon_platform::keystore::KeyLocator],
    ) -> std::io::Result<()> {
        PlatformFiles.retire_attempts(target, names)
    }

    fn record_superseded_name(
        &self,
        target: pigeon_platform::key_files::KeyFileTarget<'_>,
        name: pigeon_store::key_files::SupersededName,
    ) -> Result<(), pigeon_platform::key_files::RecordAttemptError> {
        self.count();
        PlatformFiles.record_superseded_name(target, name)
    }
}

/// The kind token of a real unlock of `key_file` (password only, kind `0x20`).
pub(crate) fn unlocked_kind_of(key_file: &KeyFile) -> UnlockedKind {
    let unlocked = with_environment(|environment| {
        unlock_password_only(
            &key_file.root_key,
            &Password::for_unlock("store test password").unwrap(),
            RamPolicy::Checked,
            environment,
        )
        .unwrap()
    });
    assert_eq!(unlocked.kind().id(), key_file.factor_kind());
    unlocked.kind()
}

/// A structurally valid key file of hardware kind `macos-se` (`0x01`): its
/// wrap never opens, it only names the kind (the layout of PS-021).
pub(crate) fn hardware_key_file() -> KeyFile {
    let mut bytes = vec![1, 0x01, 0x01, 0, 1, 0x13];
    bytes.extend_from_slice(&262_144_u32.to_le_bytes());
    bytes.extend_from_slice(&3_u32.to_le_bytes());
    bytes.extend_from_slice(&4_u32.to_le_bytes());
    bytes.extend_from_slice(&[0x01; 16]);
    bytes.extend_from_slice(&[0xaa; 12 + 48]);
    KeyFile {
        root_key: WrappedRootKey::from_bytes(&bytes).unwrap(),
        database_key: WrappedDatabaseKey::from_bytes(&[1; 61]).unwrap(),
    }
}
