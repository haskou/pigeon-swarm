// SPDX-License-Identifier: AGPL-3.0-only
//! Unlocking the key files of an existing profile (spec section 3.3, ADR 0002
//! section 2.5, ADR 0008 sections 2.7 and 2.10): the password (and, on T1, the
//! factor of the OS credential store) opens the root key, by the kind of the key
//! file (`key_protection`), a raised wrap is stored, the database key opens the
//! database.

use std::path::Path;

use pigeon_crypto::{
    kdf::RamPolicy,
    local_protection::{
        RootKey, UnlockedKind,
        database_key::{DatabaseKey, open_database_key},
    },
    password::Password,
};
use pigeon_platform::error_chain::chain_text;
use pigeon_store::{
    database::Database,
    key_files::{KeyFile, KeyFiles, Locator},
};

use super::{Environment, ProfileError, held_lock::HeldLock, key_protection::unlock_root_key};

/// What an unlock hands back: the root key, the open database and the token of
/// the wrap that opened.
pub(super) type OpenedKeyFile = (RootKey, Database, UnlockedKind);

/// Opens an existing profile: unlock, store a raised wrap, open the database.
///
/// `locator` is the locator the store read with `key_file` (none for T2): a T1
/// key file opens with the password and the factor of the item it names.
///
/// `lock` is the profile lock the caller holds for `database_path`: storing
/// the raised wrap is a key-file rewrite and needs it (PS-862). No product
/// handle can skip the raise: only the build of the unit tests has a handle
/// without the lock (`held_lock`), and that handle stores nothing.
///
/// The token is the proof of the unlock for `KeyFiles::remove_other_locators`
/// (PS-247): it names the wrap that opened, or the raised wrap stored in its
/// place, so it stays valid after the raise stored below.
pub(super) fn unlock(
    files: &KeyFiles<'_>,
    lock: &mut HeldLock,
    (key_file, locator): (&KeyFile, Option<&Locator>),
    typed: &str,
    database_path: &Path,
    environment: &Environment,
) -> Result<OpenedKeyFile, ProfileError> {
    report_widened_modes(files, key_file.factor_kind());
    let password = Password::for_unlock(typed)?;
    let unlocked = unlock_root_key(
        key_file,
        locator,
        &password,
        RamPolicy::Checked,
        environment,
    )?;
    // The password opened the key file: only now is a wider mode found at
    // read set back to 0600 (ADR 0008 section 2.10). A failure does not fail
    // the unlock (the file holds no secret) and is retried at the next start.
    if let Err(error) = files.restrict_to_owner(key_file.factor_kind()) {
        tracing::warn!(error = %chain_text(&error), "the key files could not be set back to owner-only");
    }
    let token = unlocked.kind();
    let (root_key, raised) = unlocked.into_parts();
    // The old wrap still opens, so a failed write loses nothing (ADR 0002
    // section 2.5): the raise is tried again at the next start. The same holds
    // for the handle without a lock (test only): it skips the write.
    match lock {
        HeldLock::Held(held) => {
            if let Some(raised) = raised
                && let Err(error) = files.replace_root_key(held, &raised)
            {
                tracing::warn!(error = %chain_text(&error), "the raised key parameters could not be stored");
            }
        }
        #[cfg(test)]
        HeldLock::Shared {} => {}
    }
    let database_key: DatabaseKey = open_database_key(&root_key, &key_file.database_key)?;
    let database = Database::open(database_path, &database_key)?;
    Ok((root_key, database, token))
}

/// After an unlock: removes the locators of the other kinds that a crashed kind
/// change left (ADR 0008 section 2.10, review SL-PS247 F2, card PS-842).
///
/// The store takes the profile lock as `&mut ProfileLock` and refuses the lock
/// of another database, so this runs only for the handle that holds the lock
/// of this file, never during a kind change, and the compiler refuses two uses
/// of one lock at once (probes `tests/ui/fail/key_files_*`). Only the build of
/// the unit tests has a handle without the lock (`held_lock`): that handle
/// removes nothing. `token` is `None` for a profile just created, which has no
/// stray locator. A failure does not fail the open: a
/// stray locator holds no secret, the key file never names it, and the next
/// open tries again, as with the raised wrap. Only the error kind is logged.
pub(super) fn remove_other_locators(
    files: &KeyFiles<'_>,
    lock: &mut HeldLock,
    token: Option<UnlockedKind>,
) {
    match lock {
        HeldLock::Held(held) => {
            if let Some(token) = token
                && let Err(error) = files.remove_other_locators(held, token)
            {
                tracing::warn!(error = %chain_text(&error), "the locators of other key kinds could not be removed");
            }
        }
        #[cfg(test)]
        HeldLock::Shared {} => {}
    }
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
                error = %chain_text(&error),
                "the mode of a key file could not be read; the unlock goes on and the next start checks it again"
            ),
        }
    }
}
