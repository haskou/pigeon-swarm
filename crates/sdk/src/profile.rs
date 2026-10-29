// SPDX-License-Identifier: AGPL-3.0-only
//! The profile of a device on disk: a `SQLCipher` database and the key file
//! next to it, opened with the local password (spec §3.3, ADR 0002, ADR 0008).
//!
//! [`Profile::open_or_create`] runs the whole chain:
//!
//! 1. no `<db>.rootkey` yet: a new root key is made under the password and
//!    hedged with the account's seed (ADR 0013 row 3,
//!    `create_password_only_with_seed`), the database key is made and wrapped
//!    under it, the key file is written, and only then the database file is
//!    created (a database without its key file could never be opened again);
//! 2. a key file exists: the root key is unlocked with the password (Argon2id,
//!    ADR 0002), the parameters are raised and the key file rewritten when the
//!    machine allows it (ADR 0002 section 2.5), and the database is opened with
//!    the database key that the root key opens;
//! 3. the profile is bound to the account of the seed (PS-411): the first open
//!    stores the account id, every open after it checks it. A seed of another
//!    account is [`ProfileError::AccountMismatch`], before anything is sent to
//!    a node, so the device key and the published prekeys of one account never
//!    run under the identity of another;
//! 4. only then is the [`DeviceState`] read from the database, or drawn and
//!    written on the first use (spec §3.2): the registration id and the device
//!    authentication key of the bundles. The binding comes first (PS-417), so a
//!    refused seed leaves no device state behind.
//!
//! The profile also keeps the mailbox keys of its device, sealed under the root
//! key: it is the [`MailboxVault`](crate::mailbox_vault::MailboxVault) of the
//! [`Messenger`](crate::Messenger) (ADR 0021 section 2.1, PS-501).
//!
//! The key files go through the store's `FileSystem` port and the memory
//! reading and the clock through the crypto crate's ports, so a test can make
//! a write fail or force a raise (`Profile::open_in`).
//!
//! The password arrives as bytes and goes straight into the zeroizing
//! `Password` type; this module never copies, logs or stores it. A wrong
//! password and an edited key file are one error on purpose (ADR 0002).

use std::{path::Path, sync::Arc};

use pigeon_core::error::CoreError;
use pigeon_crypto::{
    account::AccountId,
    device::DeviceId,
    error::{CryptoError, LocalProtectionError, PasswordError, SeedError},
    kdf::RamPolicy,
    local_protection::{
        RootKey, create_password_only_with_seed,
        database_key::{DatabaseKey, create_database_key, open_database_key},
        unlock_password_only,
    },
    password::Password,
    seed::Seed,
};
use pigeon_platform::clock::SystemClock;
use pigeon_store::{
    account_binding,
    database::Database,
    device_state::DeviceState,
    error::StoreError,
    key_files::{FileSystem, KeyFile, KeyFiles, PlatformFiles},
    prekey_ids::UsedPrekeyIds,
};

pub use self::first_message::{ProfileInbox, ReceiveError};
pub use self::linking_route::InboxError;
use self::{claims::PrekeyIdClaims, environment::Environment, held_prekeys::mark_held_ids_used};
pub use crate::linking::InboxOutcome;

/// Why a profile could not be opened or created. No variant carries the
/// password, the seed or a key.
#[derive(Debug, thiserror::Error)]
pub enum ProfileError {
    /// The password bytes are not UTF-8 text.
    #[error("the password is not valid UTF-8 text")]
    PasswordEncoding,
    /// The password cannot be used (empty, too long, or, for a new profile, a
    /// code point that is not assigned).
    #[error(transparent)]
    Password(#[from] PasswordError),
    /// The seed is not canonical.
    #[error(transparent)]
    Seed(#[from] SeedError),
    /// The key wraps refused: a wrong password, or an edited key file.
    #[error(transparent)]
    Protection(#[from] LocalProtectionError),
    /// The profile belongs to another account than the seed derives (PS-411).
    /// Neither the seed nor either account id is in the error.
    #[error("the profile belongs to another account than this seed")]
    AccountMismatch,
    /// The profile holds another device id than the one asked for (ADR 0025
    /// A9): a device keeps the id it was created with.
    #[error("the profile holds another device id")]
    DeviceIdMismatch,
    /// The stored device id is not one id of `1..=127`; nothing is rewritten
    /// over it.
    #[error("the stored device id is malformed")]
    DeviceIdMalformed,
    /// A profile already exists at this path: a new one is not made over it.
    #[error("a profile already exists at this path")]
    AlreadyExists,
    /// The account of the seed could not be derived.
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    /// The account could not be opened on the device.
    #[error(transparent)]
    Core(#[from] CoreError),
    /// The key file or the database could not be used.
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// What an open of a profile may do when a profile is, or is not, already at
/// the path (`Profile::open_in_as`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum OpenMode {
    /// Open the profile that is there, or create one when there is none.
    OpenOrCreate,
    /// Create a profile and refuse a path that holds one: the caller decided
    /// from its own state that nothing is there, and must never end up holding
    /// a profile that another caller of the same path made (PS-693).
    CreateNew,
    /// Open the profile that is there and never create one.
    OpenExisting,
}

/// A device's profile, open: what the device keeps between runs.
///
/// Holds a secret (the device authentication key), so it has no `Debug`,
/// `Clone` or `Serialize`.
pub struct Profile {
    device: Arc<DeviceState>,
    /// The id of this device in its account, fixed when the profile was made.
    device_id: DeviceId,
    database: Database,
    /// Seals the private prekeys the profile keeps (PS-421). Zeroizes on drop.
    root_key: RootKey,
}

impl Profile {
    /// Opens the profile whose database is the file `database_path`, or creates
    /// it when it has no key file yet (see the module documentation).
    ///
    /// `password` is the typed text as bytes (UTF-8). A new profile applies the
    /// set-time checks of ADR 0002 section 2.2 to it; an existing one only
    /// derives from it. `seed_bytes` (64 characters of `[0-9a-z]`) hedges the
    /// root key of a new profile and, for every profile, names the account the
    /// profile must belong to (the first open binds it).
    ///
    /// Argon2id runs for about a second and uses 256 MiB or more, so call this
    /// before the async runtime is busy, or on a blocking thread.
    ///
    /// # Errors
    /// [`ProfileError::Protection`] with `WrongPasswordOrFactor` for a wrong
    /// password; [`ProfileError::Password`] and [`ProfileError::PasswordEncoding`]
    /// for a password that cannot be used; [`ProfileError::Seed`] for a seed
    /// that is not canonical; [`ProfileError::AccountMismatch`] when the
    /// profile belongs to the account of another seed;
    /// [`ProfileError::Store`] for a missing or damaged database or key file,
    /// or a database file without a key file.
    pub fn open_or_create(
        database_path: &Path,
        password: &[u8],
        seed_bytes: &[u8],
    ) -> Result<Self, ProfileError> {
        let seed = Seed::from_provisioning(seed_bytes)?;
        Self::open_or_create_with_seed(database_path, password, &seed)
    }

    /// As [`Profile::open_or_create`], for a seed that is already parsed.
    pub(crate) fn open_or_create_with_seed(
        database_path: &Path,
        password: &[u8],
        seed: &Seed,
    ) -> Result<Self, ProfileError> {
        Self::open_in(
            database_path,
            password,
            seed,
            &PlatformFiles,
            &Environment::for_open(),
        )
    }

    /// As [`Profile::open_or_create_with_seed`], over the given file system
    /// and platform environment: the production path passes the real ones, a
    /// test passes a file system that fails a write or a memory reading that
    /// allows a raise.
    pub(crate) fn open_in(
        database_path: &Path,
        password: &[u8],
        seed: &Seed,
        file_system: &dyn FileSystem,
        environment: &Environment,
    ) -> Result<Self, ProfileError> {
        Self::open_in_as(
            database_path,
            password,
            seed,
            (None, OpenMode::OpenOrCreate),
            file_system,
            environment,
        )
    }

    /// As [`Profile::open_in`], asking for the device id `requested` (`None`
    /// keeps the id an existing profile has and gives a new one the first id)
    /// and applying `mode` to a path that holds a profile or does not.
    ///
    /// `request` is the pair (device id, mode) so the signature stays short.
    pub(crate) fn open_in_as(
        database_path: &Path,
        password: &[u8],
        seed: &Seed,
        request: (Option<DeviceId>, OpenMode),
        file_system: &dyn FileSystem,
        environment: &Environment,
    ) -> Result<Self, ProfileError> {
        let (requested, mode) = request;
        let typed = std::str::from_utf8(password).map_err(|_| ProfileError::PasswordEncoding)?;
        let files = KeyFiles::new(database_path, file_system)?;
        let (root_key, database) = match files.read_for_unlock() {
            Ok(_) if mode == OpenMode::CreateNew => return Err(ProfileError::AlreadyExists),
            Ok((key_file, _locator)) => {
                unlock(&files, &key_file, typed, database_path, environment)?
            }
            Err(StoreError::NoProfile) if mode == OpenMode::OpenExisting => {
                return Err(StoreError::NoProfile.into());
            }
            Err(StoreError::NoProfile) => {
                create(&files, typed, seed, requested, database_path, environment)?
            }
            Err(error) => return Err(error.into()),
        };
        // Bound before the device state is drawn, so a seed of another account
        // is refused with nothing written for it (PS-417).
        bind_account(&database, seed)?;
        let device_id = device_id::bind_or_check(&database, requested)?;
        let device = DeviceState::load_or_create(&database, &root_key)?;
        // After the device state: it proves the root key, so a held set that
        // does not open is a mismatch of ids, not a wrong password (PS-421).
        mark_held_ids_used(&database, &root_key, device.registration_id(), device_id)?;
        Ok(Self {
            device: Arc::new(device),
            device_id,
            database,
            root_key,
        })
    }

    /// Checks, before anything is made, that a new profile can be created at
    /// `database_path` with `password`: no profile or database file is there
    /// yet and the password passes the set-time checks of ADR 0002 section 2.2.
    ///
    /// A client calls this before it shows a new seed, so the user does not
    /// write down a seed that no profile can then hold. It derives no key.
    ///
    /// # Errors
    /// [`ProfileError::AlreadyExists`] when a key file or a database file is
    /// there; [`ProfileError::Password`] and [`ProfileError::PasswordEncoding`]
    /// for a password that cannot be set; [`ProfileError::Store`] for a path
    /// without a file name or an unreadable key file.
    pub fn check_new(database_path: &Path, password: &[u8]) -> Result<(), ProfileError> {
        let typed = std::str::from_utf8(password).map_err(|_| ProfileError::PasswordEncoding)?;
        let files = KeyFiles::new(database_path, &PlatformFiles)?;
        match files.read_for_unlock() {
            Ok(_) => return Err(ProfileError::AlreadyExists),
            Err(StoreError::NoProfile) => {}
            Err(error) => return Err(error.into()),
        }
        if database_path.exists() {
            return Err(ProfileError::AlreadyExists);
        }
        Password::for_set(typed)?;
        Ok(())
    }

    /// The one-time prekey ids this device has used (ADR 0014 section 2.6
    /// rule 4), read from the profile.
    ///
    /// # Errors
    /// [`StoreError::PrekeyIdsMalformed`] and [`StoreError::Sqlite`].
    pub(crate) fn used_prekey_ids(&self) -> Result<UsedPrekeyIds, StoreError> {
        UsedPrekeyIds::load(&self.database)
    }

    /// Starts drawing one-time prekey ids that no other handle or process of
    /// this profile has taken (see [`PrekeyIdClaims`]).
    ///
    /// # Errors
    /// [`StoreError::PrekeyIdsMalformed`] and [`StoreError::Sqlite`].
    pub(crate) fn prekey_id_claims(&self) -> Result<PrekeyIdClaims<'_>, StoreError> {
        Ok(PrekeyIdClaims::new(&self.database, self.used_prekey_ids()?))
    }

    /// The state of this device: its registration id and authentication key.
    #[must_use]
    pub const fn device(&self) -> &Arc<DeviceState> {
        &self.device
    }
}

/// Binds the profile to the account of `seed`, or checks the binding it has.
fn bind_account(database: &Database, seed: &Seed) -> Result<(), ProfileError> {
    let account_id = AccountId::of(&seed.identity()?.public_key()?);
    account_binding::bind_or_check(database, &account_id).map_err(|error| match error {
        StoreError::AccountMismatch => ProfileError::AccountMismatch,
        other => other.into(),
    })
}

/// Opens an existing profile: unlock, store a raised wrap, open the database.
fn unlock(
    files: &KeyFiles<'_>,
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
    if let Some(raised) = raised {
        // The old wrap still opens, so a failed write loses nothing (ADR 0002
        // section 2.5): the raise is tried again at the next start.
        if let Err(error) = files.replace_root_key(&raised) {
            tracing::warn!(%error, "the raised key parameters could not be stored");
        }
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
    for (path, owner_only) in files.owner_only_modes(kind) {
        match owner_only {
            Ok(true) => {}
            Ok(false) => tracing::warn!(
                file = %path.display(),
                "a key file is readable beyond its owner; it is set back to 0600 after a successful unlock"
            ),
            Err(error) => tracing::warn!(
                file = %path.display(),
                %error,
                "the mode of a key file could not be read; the unlock goes on and the next start checks it again"
            ),
        }
    }
}

/// Creates a new profile: key file first, then the database it opens, which
/// holds the device id from its first moment (`device_id::create_database`).
fn create(
    files: &KeyFiles<'_>,
    typed: &str,
    seed: &Seed,
    requested: Option<DeviceId>,
    database_path: &Path,
    environment: &Environment,
) -> Result<(RootKey, Database), ProfileError> {
    // A database file without a key file cannot be opened by anyone: refuse
    // before anything is written, instead of stranding a new key file.
    if database_path.exists() {
        return Err(StoreError::DatabaseFile.into());
    }
    let password = Password::for_set(typed)?;
    let (root_key, wrapped_root_key) = environment.with(|unlock_environment| {
        create_password_only_with_seed(&password, seed, &SystemClock, unlock_environment)
    })?;
    let (database_key, wrapped_database_key) = create_database_key(&root_key)?;
    let key_file = KeyFile {
        root_key: wrapped_root_key,
        database_key: wrapped_database_key,
    };
    // The key file is created exclusively: of two callers that both saw no
    // profile, the one that loses gets `AlreadyExists` and writes nothing.
    files.create(&key_file, None).map_err(|error| match error {
        StoreError::AlreadyExists => ProfileError::AlreadyExists,
        other => ProfileError::from(other),
    })?;
    let database = device_id::create_database(database_path, &database_key, requested)?;
    Ok((root_key, database))
}

mod claims;
pub(crate) mod device_id;
pub(crate) mod environment;
mod first_message;
mod held_prekeys;
mod linked_grants;
mod linking_route;
pub mod own_records;
mod received_grants;
mod stored_contacts;
#[cfg(test)]
mod test_environment;
#[cfg(test)]
mod tests;
mod vault;
