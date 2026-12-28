// SPDX-License-Identifier: AGPL-3.0-only
//! The unlock token and key file of a real hardware profile.

use crate::shared::with_environment;
use pigeon_crypto::kdf::RamPolicy;
use pigeon_crypto::local_protection::database_key::WrappedDatabaseKey;
use pigeon_crypto::local_protection::{
    UnlockedKind, WrappedRootKey, unlock_password_only_for_tests,
};
use pigeon_crypto::password::Password;
use pigeon_store::key_files::KeyFile;

/// The kind token of a real unlock of `key_file` (password only, kind `0x20`).
pub(crate) fn unlocked_kind_of(key_file: &KeyFile) -> UnlockedKind {
    let unlocked = with_environment(|environment| {
        unlock_password_only_for_tests(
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

/// A structurally valid key file of hardware kind `windows-tpm` (`0x02`): its
/// wrap never opens, it only names the kind (the layout of ADR 0008 section 2.10).
pub(crate) fn hardware_key_file() -> KeyFile {
    let mut bytes = vec![1, 0x01, 0x02, 0, 1, 0x13];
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
