// SPDX-License-Identifier: AGPL-3.0-only
//! Unlocking the key files of an existing profile (spec section 3.3, ADR 0002
//! section 2.5, ADR 0008 sections 2.7 and 2.10): the password (and, on T1, the
//! factor of the OS credential store, or on T0 of the security chip) opens the root key, by the
//! kind of the key file ([`crate::by_kind`]), a raised wrap is stored, the database key opens
//! the database.

use std::path::Path;

use pigeon_crypto::{
    kdf::RamPolicy,
    local_protection::{
        UnlockedKind,
        database_key::{DatabaseKey, open_database_key},
    },
    password::Password,
};
use pigeon_platform::error_chain::chain_text;
use pigeon_store::{
    database::Database,
    key_files::{KeyFile, KeyFiles, Locator},
};

use crate::{
    by_kind::unlock_root_key, error::KeyProtectionError, handle::RootKeyHandle,
    held_lock::FileLock, ports::Ports,
};
use pigeon_key_protection_charter::KeyProtectionCharter;

/// What an unlock hands back: the handle of the root key, the open database and
/// the token of the wrap that opened.
pub(crate) type OpenedKeyFile = (RootKeyHandle, Database, UnlockedKind);

/// One unlock attempt as the user made it: the typed password and the memory
/// policy of its root-key derivation (`Proceed` only when the user chose Try
/// anyway on this attempt, ADR 0002 section 2.4.1 rules a to d).
#[derive(Clone, Copy)]
pub(crate) struct Attempt<'a> {
    /// The password as typed, before its normalization.
    pub(crate) typed: &'a str,
    /// The memory policy of the root-key derivation of this attempt only.
    pub(crate) ram: RamPolicy,
}

/// Opens an existing profile: unlock, store a raised wrap, open the database.
/// `locator` was read with `key_file` (none for T2); `attempt` is the typed
/// password and the memory policy of its derivation. `lock` is the profile lock
/// the caller holds: storing the raised wrap needs it, and no product handle
/// can skip the raise. The token proves the unlock for `remove_other_locators`:
/// it names the wrap that opened or the raised wrap stored in its place.
pub(crate) fn unlock(
    files: &KeyFiles<'_>,
    lock: &mut dyn FileLock,
    key_file: &KeyFile,
    locator: Option<&Locator>,
    attempt: Attempt<'_>,
    database_path: &Path,
    ports: &Ports<'_>,
) -> Result<OpenedKeyFile, KeyProtectionError> {
    report_widened_modes(files, key_file.factor_kind());
    let password = Password::for_unlock(attempt.typed)?;
    // The policy reaches the root-key derivation only; the raise inside it
    // derives under `Checked` (ADR 0002 section 2.4.1 rule d).
    let unlocked = unlock_root_key(
        files,
        lock,
        key_file,
        locator,
        &password,
        attempt.ram,
        ports,
    )?;
    // The password opened the key file: only now is a wider mode found at
    // read set back to 0600 (ADR 0008 section 2.10). A failure does not fail
    // the unlock (the file holds no secret) and is retried at the next start.
    if let Err(error) = files.restrict_to_owner(key_file.factor_kind()) {
        tracing::warn!(error = %chain_text(&error), "the key files could not be set back to owner-only");
    }
    let token = unlocked.kind();
    let (root_key, raised) = unlocked.into_parts(&KeyProtectionCharter::mint());
    // The old wrap still opens, so a failed write loses nothing (ADR 0002
    // section 2.5): the raise is tried again at the next start. A handle that
    // holds no lock (a test that plays a second process) skips the write.
    if let Ok(held) = lock.profile_lock()
        && let Some(raised) = raised
        && let Err(error) = files.replace_root_key(held, &raised, &KeyProtectionCharter::mint())
    {
        tracing::warn!(error = %chain_text(&error), "the raised key parameters could not be stored");
    }
    let database_key: DatabaseKey = open_database_key(&root_key, &key_file.database_key)?;
    let database = Database::open(database_path, &database_key)?;
    Ok((RootKeyHandle::new(root_key), database, token))
}

/// After an unlock: removes the locators of the other kinds that a crashed kind
/// change left (ADR 0008 section 2.10). The store takes `&mut ProfileLock` and
/// refuses another database's lock, so it runs only for the handle that holds
/// the lock, never in a kind change. A failure does not fail the open (the
/// stray holds no secret); only the error kind is logged.
pub(crate) fn remove_other_locators(
    files: &KeyFiles<'_>,
    lock: &mut dyn FileLock,
    token: Option<UnlockedKind>,
) {
    if let Ok(held) = lock.profile_lock()
        && let Some(token) = token
        && let Err(error) = files.remove_other_locators(held, token)
    {
        tracing::warn!(error = %chain_text(&error), "the locators of other key kinds could not be removed");
    }
}

/// Reports each key file of `kind` whose mode is wider than owner-only, once
/// per read. The read is not refused: the file holds no secret, and the mode is
/// set back after a successful unlock (ADR 0008 section 2.10, "reported, not
/// refused"). A mode that cannot be read is skipped. Only the path and error
/// are logged.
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
