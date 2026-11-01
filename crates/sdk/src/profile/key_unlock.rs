// SPDX-License-Identifier: AGPL-3.0-only
//! Unlocking the key files of an existing profile (spec section 3.3, ADR 0002
//! section 2.5, ADR 0008 section 2.10): the password opens the root key, a
//! raised wrap is stored, the database key opens the database.

use std::path::Path;

use pigeon_crypto::{
    kdf::RamPolicy,
    local_protection::{
        RootKey,
        database_key::{DatabaseKey, open_database_key},
        unlock_password_only,
    },
    password::Password,
};
use pigeon_platform::profile_lock::ProfileLock;
use pigeon_store::{
    database::Database,
    key_files::{KeyFile, KeyFiles},
};

use super::{Environment, ProfileError};

/// Opens an existing profile: unlock, store a raised wrap, open the database.
///
/// `lock` is the profile lock the caller holds for `database_path`: storing
/// the raised wrap is a key-file rewrite and needs it (PS-862). It is `None`
/// only for a handle opened inside `Profile::sharing_the_file` (a unit test
/// that plays a second process), which then stores no raise.
pub(super) fn unlock(
    files: &KeyFiles<'_>,
    lock: Option<&mut ProfileLock>,
    key_file: &KeyFile,
    typed: &str,
    database_path: &Path,
    environment: &Environment,
) -> Result<(RootKey, Database), ProfileError> {
    report_widened_modes(files, key_file.factor_kind());
    let password = Password::for_unlock(typed)?;
    let unlocked = environment.with(|unlock_environment| {
        unlock_password_only(
            &key_file.root_key,
            &password,
            RamPolicy::Checked,
            unlock_environment,
        )
    })?;
    // The password opened the key file: only now is a wider mode found at
    // read set back to 0600 (ADR 0008 section 2.10). A failure does not fail
    // the unlock (the file holds no secret) and is retried at the next start.
    if let Err(error) = files.restrict_to_owner(key_file.factor_kind()) {
        tracing::warn!(%error, "the key files could not be set back to owner-only");
    }
    let (root_key, raised) = unlocked.into_parts();
    // The old wrap still opens, so a failed write loses nothing (ADR 0002
    // section 2.5): the raise is tried again at the next start. The same holds
    // for the handle without a lock (test only): it skips the write.
    if let (Some(raised), Some(lock)) = (raised, lock)
        && let Err(error) = files.replace_root_key(lock, &raised)
    {
        tracing::warn!(%error, "the raised key parameters could not be stored");
    }
    let database_key: DatabaseKey = open_database_key(&root_key, &key_file.database_key)?;
    let database = Database::open(database_path, &database_key)?;
    Ok((root_key, database))
}

/// Reports each key file of `kind` whose mode is wider than owner-only, once
/// per read. The read is not refused: the file holds no secret, and the mode
/// is set back only after a successful unlock (ADR 0008 section 2.10, PS-248).
/// A mode that cannot be read is warned about and skipped for the same reason:
/// it does not refuse the unlock (ADR 0008 section 2.10 "reported, not
/// refused"; review finding 1), and the next start checks it again. Only the
/// path and the error are logged, never a password or a key.
fn report_widened_modes(files: &KeyFiles<'_>, kind: u8) {
    for (reported, owner_only) in files.owner_only_modes(kind) {
        match owner_only {
            Ok(true) => {}
            Ok(false) => tracing::warn!(
                file = %reported,
                "a key file is readable beyond its owner; it is set back to 0600 after a successful unlock"
            ),
            Err(error) => tracing::warn!(
                file = %reported,
                %error,
                "the mode of a key file could not be read; the unlock goes on and the next start checks it again"
            ),
        }
    }
}
