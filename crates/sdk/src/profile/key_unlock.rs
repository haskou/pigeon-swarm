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
/// `locator` was read with `key_file` (none for T2). `lock` is the profile lock
/// the caller holds: storing the raised wrap needs it, and no product handle
/// can skip the raise. The token proves the unlock for `remove_other_locators`:
/// it names the wrap that opened or the raised wrap stored in its place.
pub(super) fn unlock(
    files: &KeyFiles<'_>,
    lock: &mut HeldLock,
    key_file: &KeyFile,
    locator: Option<&Locator>,
    typed: &str,
    #[cfg_attr(
        not(test),
        expect(
            unused_variables,
            reason = "only the test handle without a lock opens the database at the spelled path"
        )
    )]
    database_path: &Path,
    environment: &Environment,
) -> Result<OpenedKeyFile, ProfileError> {
    report_widened_modes(files, key_file.factor_kind())?;
    let password = Password::for_unlock(typed)?;
    let unlocked = unlock_root_key(
        key_file,
        locator,
        &password,
        RamPolicy::Checked,
        environment,
    )?;
    // The password opened the key file: only now is a wider mode found at
    // read set back to 0600 (ADR 0008 section 2.10). A file that cannot be set
    // back stays readable by others, so the unlock fails (fail closed): nothing
    // is opened past a file of the profile that may be shared.
    files.restrict_to_owner(key_file.factor_kind())?;
    let token = unlocked.kind();
    #[expect(
        clippy::disallowed_methods,
        reason = "lifecycle set: the one place the open chain takes the root key out of an unlock (ADR 0028 section 2.5.5, holder 2)"
    )]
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
    // At the canonical path the lock judged, never at the spelling (a link in
    // it is resolved again by `SQLite`): `KeyFiles::open_database`.
    let database = match lock {
        HeldLock::Held(held) => files.open_database(held, &database_key)?,
        #[cfg(test)]
        HeldLock::Shared {} => {
            #[expect(
                clippy::disallowed_methods,
                reason = "the shared handle of the tests holds no profile lock of its own: the handle that holds it opened this database first"
            )]
            let shared = Database::open(database_path, &database_key);
            shared?
        }
    };
    Ok((root_key, database, token))
}

/// After an unlock: removes the locators of the other kinds that a crashed kind
/// change left (ADR 0008 section 2.10). The store takes `&mut ProfileLock` and
/// refuses another database's lock, so it runs only for the handle that holds
/// the lock, never in a kind change. A failure does not fail the open (the
/// stray holds no secret); only the error kind is logged.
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

/// Reports each key file of `kind`, and the database, whose mode bits are
/// wider than owner-only, once per read, before the password is derived. Wide
/// bits are not refused: the file holds no secret, and the mode is set back
/// after a successful unlock (ADR 0008 section 2.10, "reported, not refused").
/// Anything else is a refusal (fail closed): a volume that keeps no owner, an
/// access control entry that may grant access (macOS), a mode that cannot be
/// read. Only the path is logged.
///
/// # Errors
///
/// `ProfileError::Store` with the first refusal, in the order of
/// `KeyFiles::owner_only_modes`.
fn report_widened_modes(files: &KeyFiles<'_>, kind: u8) -> Result<(), ProfileError> {
    for (reported, owner_only) in files.owner_only_modes(kind) {
        if !owner_only? {
            tracing::warn!(
                file = %reported,
                "a key file or the database is readable beyond its owner; it is set back to owner-only after a successful unlock"
            );
        }
    }
    Ok(())
}
