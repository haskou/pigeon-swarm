// SPDX-License-Identifier: AGPL-3.0-only
//! The profile of a device on disk: a `SQLCipher` database and the key file
//! next to it, opened with the local password (spec §3.3, ADR 0002, ADR 0008).
//!
//! [`Profile::open_or_create`] runs the whole chain:
//!
//! 1. no `<db>.rootkey` yet: a new root key is made under the password, hedged
//!    with the account's seed (ADR 0013 row 3), at the tier of the first-run
//!    selection (ADR 0008 section 2.3 rule 3, `key_protection`): T1 through the
//!    attempt list and the OS credential store when it answers, else T2; the
//!    database key is made and wrapped under it, the key file is written, and
//!    only then the database file is created (a database without its key file
//!    could never be opened again);
//! 2. a key file exists: the root key is unlocked by the kind of the key file
//!    (the password, Argon2id, ADR 0002, and on T1 the factor of the store),
//!    the parameters are raised and the key file rewritten when the machine
//!    allows it (ADR 0002 section 2.5), the database is opened with the
//!    database key that the root key opens, and once the open is decided the
//!    attempt list of the path is cleaned up (ADR 0008 section 2.10);
//! 3. the profile is bound to the account of the seed (PS-411): a new profile
//!    holds the account id and the seed sealed under the root key from its
//!    first moment (one transaction, PS-826), every open after it checks them.
//!    A seed of another account is [`ProfileError::AccountMismatch`], before
//!    anything is sent to a node, so the device key and the published prekeys
//!    of one account never run under the identity of another. [`Profile::open`]
//!    takes the password only and opens the sealed seed instead
//!    (`stored_seed`);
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

use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

use pigeon_crypto::{account::AccountId, device::DeviceId, local_protection::RootKey, seed::Seed};
use pigeon_platform::clock::SystemClock;
use pigeon_store::{
    database::Database,
    device_state::DeviceState,
    error::StoreError,
    key_files::{FileSystem, KeyFiles, PlatformFiles},
    prekey_ids::UsedPrekeyIds,
};

pub use self::activation_records::GrantsPending;
pub(crate) use self::authorization::SpentAuthorization;
pub use self::authorization::{AuthorizationError, AuthorizationMethod, UserAuthorization};
pub use self::device_send::FetchedDeviceList;
pub use self::error::ProfileError;
pub use self::first_message::{ProfileInbox, ReceiveError};
pub use self::key_protection::{FirstRunChoice, KeyProtection, KeyStoreClass, SetUpRefusal};
pub use self::linking_route::InboxError;
pub(crate) use self::open_mode::OpenMode;
use self::{
    claims::PrekeyIdClaims,
    create::create,
    environment::Environment,
    held_lock::HeldLock,
    held_prekeys::mark_held_ids_used,
    key_unlock::{remove_other_locators, unlock},
    own_observation::EventHub,
    stored_seed::SeedSource,
};
pub use crate::linking::InboxOutcome;
use crate::linking::OwnLinking;

/// A device's profile, open: what the device keeps between runs.
///
/// Holds a secret (the device authentication key), so it has no `Debug`,
/// `Clone` or `Serialize`.
pub struct Profile {
    device: Arc<DeviceState>,
    /// The one linking state of this profile file (rule A1 of ADR 0025 section
    /// 2.8.4; card PS-730). Made when the profile opens; handed out only as
    /// clones of this handle. It is one per file, not only per object, because
    /// `_lock` keeps every other open of the file out.
    linking: OwnLinking,
    /// The id of this device in its account, fixed when the profile was made.
    device_id: DeviceId,
    /// The account this profile is bound to, derived once from the seed at
    /// open: the removed-state check before every send reads the observed set
    /// under it without unsealing the seed again (ADR 0027 section 2.4; review
    /// SL-PS804 L4).
    account_id: AccountId,
    /// Where the database and its key file are, for the confirmation by
    /// password ([`Profile::authorize`]), which reads the key file again.
    database_path: PathBuf,
    database: Database,
    /// The events of the own-device notice (ADR 0027 section 2.5): queued
    /// after each commit that raised notices, and with the pending ones at
    /// every unlock.
    events: EventHub,
    /// Seals the private prekeys the profile keeps (PS-421). Zeroizes on drop.
    root_key: RootKey,
    /// The single-open lock of the profile file. Declared last so it is
    /// released after the database is closed. A product build has only the
    /// held form (`held_lock`, pinned there).
    _lock: HeldLock,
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
    /// or a database file without a key file; [`ProfileError::AlreadyOpen`]
    /// when another `Profile` on the same file is alive, in this process or
    /// another one.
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
        // First of all, before any file of the profile is read or written: two
        // handles on one profile would hold two linking states (card PS-730).
        Self::open_from(
            error::take_the_lock(database_path)?,
            (database_path, password),
            SeedSource::Caller(seed),
            request,
            file_system,
            environment,
        )
    }

    /// As [`Profile::open_in_as`], with the seed from `source`: the caller's,
    /// or the one the profile keeps (`stored_seed`, PS-826). Only a caller's
    /// seed can create a profile. `lock` is the profile lock of
    /// `database_path`, taken (or, for the activation of a new device, handed
    /// over, card PS-866) by the caller before any file of the profile is
    /// read; the profile keeps it.
    fn open_from(
        mut lock: HeldLock,
        (database_path, password): (&Path, &[u8]),
        source: SeedSource<'_>,
        request: (Option<DeviceId>, OpenMode),
        file_system: &dyn FileSystem,
        environment: &Environment,
    ) -> Result<Self, ProfileError> {
        let (requested, mode) = request;
        let typed = std::str::from_utf8(password).map_err(|_| ProfileError::PasswordEncoding)?;
        let files = KeyFiles::new(database_path, file_system)?;
        let (root_key, database, token) = match files.read_for_unlock() {
            Ok(_) if mode == OpenMode::CreateNew => return Err(ProfileError::AlreadyExists),
            Ok((key_file, locator)) => {
                let (root_key, database, token) = unlock(
                    &files,
                    &mut lock,
                    (&key_file, locator.as_ref()),
                    typed,
                    database_path,
                    environment,
                )?;
                (root_key, database, Some(token))
            }
            Err(StoreError::NoProfile)
                if matches!(mode, OpenMode::OpenExisting | OpenMode::OpenUnconfirmed) =>
            {
                return Err(StoreError::NoProfile.into());
            }
            Err(StoreError::NoProfile) => {
                let seed = source.caller().ok_or(StoreError::NoProfile)?;
                let by_recovery = mode == OpenMode::CreateNew;
                // The key files of a new profile are written under its lock
                // (card PS-865, finding E4). A handle without the lock (only
                // the play of a second process in a unit test) creates
                // nothing: another handle holds the file.
                let (root_key, database) = match &mut lock {
                    HeldLock::Held(creation_lock) => create(
                        &files,
                        creation_lock,
                        typed,
                        seed,
                        (requested, by_recovery),
                        database_path,
                        environment,
                    )?,
                    #[cfg(test)]
                    HeldLock::Shared {} => {
                        return Err(ProfileError::AlreadyOpen);
                    }
                };
                (root_key, database, None)
            }
            Err(error) => return Err(error.into()),
        };
        // Bound before the device state is drawn, so a seed of another account
        // is refused with nothing written for it (PS-417); the stored seed is
        // opened and checked against the binding here too (PS-826).
        let account_id = stored_seed::check_open_account(&database, &root_key, source)?;
        // Before anything else is read or drawn: a profile that is not yet a
        // usable identity opens for the recovery that made it and for nobody
        // else.
        if mode != OpenMode::OpenUnconfirmed {
            own_records::listing::refuse_unconfirmed_listing(&database)?;
        }
        let device_id = device_id::bind_or_check(&database, requested)?;
        let device = DeviceState::load_or_create(&database, &root_key)?;
        // After the device state: it proves the root key, so a held set that
        // does not open is a mismatch of ids, not a wrong password (PS-421).
        mark_held_ids_used(&database, &root_key, device.registration_id(), device_id)?;
        // The pending notices are reported at every unlock, before any network
        // request (ADR 0027 section 2.4); read from the store only.
        let events = EventHub::at_unlock(&database)?;
        // The sessions of every key a contact holds as revoked go before the
        // profile is returned: no send or receive can meet one (ADR 0011 section
        // 2.6 point 6.5, PS-348). Still before the key files are cleaned up.
        revoked_sessions::sweep(&database)?;
        // Last, so a refused open leaves every key file as it found it (PS-842).
        let unlocked = token.is_some();
        remove_other_locators(&files, &mut lock, token);
        // P1 (card PS-959): the result of the open is fixed, and the run cannot
        // change it. A creation ran its own clean-up before its record.
        if unlocked {
            key_protection::clean_up_key_store(&files, &mut lock, environment);
        }
        Ok(Self {
            device: Arc::new(device),
            linking: OwnLinking::with_platform_clock(Arc::new(SystemClock)),
            device_id,
            account_id,
            database_path: database_path.to_path_buf(),
            database,
            events,
            root_key,
            _lock: lock,
        })
    }

    /// Checks, before anything is made, that a new profile can be created at
    /// `database_path` with `password`: no profile or database file is there
    /// yet and the password passes the set-time checks of ADR 0002 section 2.2.
    ///
    /// A client calls this before it shows a new seed, so the user does not
    /// write down a seed that no profile can then hold. It derives no key, and
    /// asks the OS credential store only whether it answers (ADR 0008 section
    /// 2.3 rule 3): one that cannot answer now refuses, as the creation would
    /// ([`Profile::check_new_with_choice`] takes the password-only choice).
    ///
    /// # Errors
    /// [`ProfileError::AlreadyExists`] when a key file or a database file is
    /// there; [`ProfileError::Password`] and [`ProfileError::PasswordEncoding`]
    /// for a password that cannot be set; [`ProfileError::Store`] for a path
    /// without a file name or an unreadable key file; [`ProfileError::Protection`]
    /// with a temporary factor error for a store that cannot answer now.
    pub fn check_new(database_path: &Path, password: &[u8]) -> Result<(), ProfileError> {
        Self::check_new_with_choice(database_path, password, FirstRunChoice::FollowSelection)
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

    /// Replaces the linking state of this profile with `linking`, for the unit
    /// tests that build a scene around a device with manual clocks and a
    /// linking already pending. The product has no such call: a profile keeps
    /// the state it made when it opened.
    #[cfg(test)]
    pub(crate) fn install_linking(&mut self, linking: OwnLinking) {
        self.linking = linking;
    }

    /// The one linking state of this profile: what `offer`, `send` and
    /// `apply_reply` run on, and what every reader of the own mailbox asks
    /// first (rule A1 of ADR 0025 section 2.8.4).
    ///
    /// A profile file has exactly one, for as long as the profile is open: the
    /// single-open lock refuses any second `Profile` on the file
    /// ([`ProfileError::AlreadyOpen`]). This handle, its clones, the
    /// [`ProfileInbox`] of [`Profile::inbox`] and the [`Receiver`](crate::Receiver)
    /// of a [`Messenger`](crate::Messenger) built over this profile as its vault
    /// all share it. There is no way to give a reader another one.
    #[must_use]
    pub const fn linking(&self) -> &OwnLinking {
        &self.linking
    }
}

pub(crate) mod activation_records;
mod authorization;
mod claims;
mod create;
pub(crate) mod device_id;
mod device_send;
pub(crate) mod environment;
mod error;
mod first_message;
mod held_lock;
mod held_prekeys;
pub(crate) mod key_protection;
mod key_unlock;
mod linked_grants;
mod linking_route;
mod open_mode;
pub mod own_exit;
pub mod own_observation;
pub mod own_records;
pub(crate) mod own_standing;
mod password_change;
pub(crate) mod pending_publication;
mod received_grants;
mod recovery_mark;
mod removal;
mod revoked_sessions;
mod sessions;
#[cfg(test)]
mod sharing;
mod stored_contacts;
pub(crate) mod stored_seed;
#[cfg(test)]
pub(crate) mod test_environment;
#[cfg(test)]
mod tests;
mod vault;
