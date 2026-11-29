// SPDX-License-Identifier: AGPL-3.0-only
//! The one function under every entry that opens or creates a profile:
//! [`Profile::open_from`] unlocks or creates the key files (`unlock_or_create`)
//! and then binds the database to the account, reads the state of the device
//! and builds the [`Profile`] (`finish_open`), in the order of ADR 0028 section
//! 2.5.8.

use std::{
    path::Path,
    sync::{Arc, Mutex},
};

use pigeon_crypto::{
    account::AccountId,
    device::DeviceId,
    local_protection::{RootKey, UnlockedKind},
    seed::Seed,
};
use pigeon_store::{
    database::Database,
    device_state::DeviceState,
    error::{KeyFileError, StoreError},
    key_files::{FileSystem, IncompleteCreation, KeyFiles},
};

use crate::profile::{
    IntroAnswers, ListsFetched, OpenMode, Profile, ProfileError,
    create::create,
    devices::{
        device_id, own_observation::EventHub, own_records, own_revoked_rows,
        rotation_schedule::RotationDelay,
    },
    directory::{contact_device_notices::ContactEventHub, revoked_rows},
    environment::Environment,
    held_lock::HeldLock,
    held_prekeys::mark_held_ids_used,
    key_protection,
    key_unlock::{remove_other_locators, unlock},
    stored_seed::{self, SeedSource},
};

/// The device id an open asks for (`None`: the one the profile has, or the first
/// for a new profile) and what it may do at the path.
type Request = (Option<DeviceId>, OpenMode);

/// What the unlock or the creation hands to the rest of the open: the root key,
/// the open database and the token of the unlock that opened (`None` for a
/// profile just created, which has no stray locator to remove).
struct Unlocked {
    root_key: RootKey,
    database: Database,
    token: Option<UnlockedKind>,
}

impl Profile {
    /// As [`Profile::open_in_as`], with the seed from `source`: the caller's,
    /// or the one the profile keeps (`stored_seed`, spec section 3.13.10,
    /// A27). Only a caller's seed can create a profile. `lock` is the profile
    /// lock of `database_path`, taken (or, for the activation of a new device,
    /// handed over, ADR 0025 section 2.8.5) by the caller before any file of the
    /// profile is read; the profile keeps it.
    pub(in crate::profile) fn open_from(
        mut lock: HeldLock,
        (database_path, password): (&Path, &[u8]),
        source: SeedSource<'_>,
        request: Request,
        file_system: &dyn FileSystem,
        environment: &Environment,
    ) -> Result<Self, ProfileError> {
        let typed = std::str::from_utf8(password).map_err(|_| ProfileError::PasswordEncoding)?;
        let files = KeyFiles::with_kdf_cost(database_path, file_system, environment.kdf_cost())?;
        let unlocked = unlock_or_create(
            &files,
            &mut lock,
            (database_path, typed),
            (source, request),
            environment,
        )?;
        Self::finish_open(
            lock,
            &files,
            unlocked,
            (database_path, source, request),
            environment,
        )
    }

    /// The second half of an open: the account binding, the checks and the
    /// reads of the database, the clean-up of the key files, and the
    /// [`Profile`]. Every step comes after the unlock or creation and keeps its
    /// place: the reason of each order is at its step.
    fn finish_open(
        mut lock: HeldLock,
        files: &KeyFiles<'_>,
        unlocked: Unlocked,
        (database_path, source, (requested, mode)): (&Path, SeedSource<'_>, Request),
        environment: &Environment,
    ) -> Result<Self, ProfileError> {
        let Unlocked {
            root_key,
            database,
            token,
        } = unlocked;
        // Bound before the device state is drawn, so a seed of another account
        // is refused with nothing written for it; the stored seed is opened
        // and checked against the binding here too (spec section 3.13.10, A27).
        let account_id = stored_seed::check_open_account(&database, &root_key, source)?;
        // Before anything else is read or drawn: a profile that is not yet a
        // usable identity opens for the recovery that made it and for nobody
        // else.
        if mode != OpenMode::OpenUnconfirmed {
            own_records::listing::refuse_unconfirmed_listing(&database)?;
        }
        let device_id = device_id::check_held(&database, requested)?;
        let device = DeviceState::load_or_create(&database, &root_key)?;
        // After the device state: it proves the root key, so a held set that
        // does not open is a mismatch of ids, not a wrong password.
        mark_held_ids_used(&database, &root_key, device.registration_id(), device_id)?;
        let (events, contact_events) = read_notices_and_sweep(&database, &account_id)?;
        clean_up_key_files(files, &mut lock, token, environment);
        Ok(Self {
            device: Arc::new(device),
            linking: environment.linking(),
            device_id,
            account_id,
            database_path: database_path.to_path_buf(),
            kdf_cost: environment.kdf_cost(),
            wall_clock: environment.wall_clock_handle(),
            rotation_delay: Mutex::new(RotationDelay::default()),
            database,
            events,
            lists_fetched: ListsFetched::default(),
            intro_answers: IntroAnswers::default(),
            contact_events,
            root_key,
            _lock: lock,
        })
    }
}

/// The notices that are reported at every unlock and the sweeps of revoked rows,
/// all from the store only, before the profile is returned and before the key
/// files are cleaned up. Returns the two event hubs of the profile.
///
/// # Errors
/// The store errors of a read or of a sweep.
fn read_notices_and_sweep(
    database: &Database,
    account_id: &AccountId,
) -> Result<(EventHub, ContactEventHub), ProfileError> {
    // The pending notices are reported at every unlock, before any network
    // request (ADR 0027 section 2.4); read from the store only.
    let events = EventHub::at_unlock(database)?;
    // The notices of removed contact devices too, from the store only (ADR
    // 0011 section 2.6, merge list, point 6.6).
    let contact_events = ContactEventHub::at_unlock(database)?;
    // The sessions of every key a contact holds as revoked go before the
    // profile is returned: no send or receive can meet one (ADR 0011 section
    // 2.6 point 6.5). Still before the key files are cleaned up.
    revoked_rows::sweep(database)?;
    // The same for the keys the own lists hold as revoked: a sibling that
    // was revoked keeps no session and no grant here either (point 6 for an
    // owner device; the transaction of an observation covers the rest).
    own_revoked_rows::sweep_own(database, account_id)?;
    Ok((events, contact_events))
}

/// The last step of an open, so a refused open leaves every key file as it found
/// it: removes the stray locators of other key kinds and cleans up the attempt
/// list (ADR 0008 section 2.10). Neither fails the open.
fn clean_up_key_files(
    files: &KeyFiles<'_>,
    lock: &mut HeldLock,
    token: Option<UnlockedKind>,
    environment: &Environment,
) {
    // Last, so a refused open leaves every key file as it found it (ADR
    // 0008 section 2.10).
    let was_unlocked = token.is_some();
    remove_other_locators(files, lock, token);
    // The result of the open is fixed, and the run cannot change it (ADR
    // 0008 section 2.10). A creation ran its own clean-up before its record.
    if was_unlocked {
        key_protection::clean_up_key_store(files, lock, environment);
    }
}

/// The first half of an open: unlocks the key files that are there, or, for a
/// mode that may create and a caller's seed, creates the profile. A creation
/// first clears the key file an earlier creation left beside its staging
/// database (`clear_before_a_creation`), a mode that never creates refuses it
/// (`refuse_an_incomplete_creation`), and the files decide, never an unlock
/// that failed.
///
/// # Errors
/// [`ProfileError::AlreadyExists`] for [`OpenMode::CreateNew`] on a path that
/// holds a profile; [`ProfileError::Store`] with `NoProfile` for a mode that
/// never creates on a path with none, or for a stored seed with no profile to
/// open; [`ProfileError::IncompleteCreation`] for a mode that never creates on
/// the files of a creation that did not finish; [`ProfileError::AlreadyOpen`] for
/// a handle without the lock (a unit test only); otherwise the errors of the
/// unlock and of the creation.
fn unlock_or_create(
    files: &KeyFiles<'_>,
    lock: &mut HeldLock,
    (database_path, typed): (&Path, &str),
    (source, (requested, mode)): (SeedSource<'_>, Request),
    environment: &Environment,
) -> Result<Unlocked, ProfileError> {
    match mode {
        OpenMode::OpenOrCreate | OpenMode::CreateNew => {
            clear_before_a_creation(files, lock, environment)?;
        }
        OpenMode::OpenExisting | OpenMode::OpenUnconfirmed => refuse_an_incomplete_creation(files)?,
    }
    match files.read_for_unlock() {
        Ok(_) if mode == OpenMode::CreateNew => Err(ProfileError::AlreadyExists),
        Ok((key_file, locator)) => {
            let (root_key, database, token) = unlock(
                files,
                lock,
                (&key_file, locator.as_ref()),
                typed,
                database_path,
                environment,
            )?;
            Ok(Unlocked {
                root_key,
                database,
                token: Some(token),
            })
        }
        Err(StoreError::KeyFile(KeyFileError::NoProfile))
            if matches!(mode, OpenMode::OpenExisting | OpenMode::OpenUnconfirmed) =>
        {
            Err(StoreError::KeyFile(KeyFileError::NoProfile).into())
        }
        Err(StoreError::KeyFile(KeyFileError::NoProfile)) => {
            let seed = source
                .caller()
                .ok_or(StoreError::KeyFile(KeyFileError::NoProfile))?;
            let by_recovery = mode == OpenMode::CreateNew;
            create_new(
                files,
                lock,
                (database_path, typed),
                (seed, (requested, by_recovery)),
                environment,
            )
        }
        Err(error) => Err(error.into()),
    }
}

/// The creation of a new profile under the lock of its path, for the arm of
/// [`unlock_or_create`] that found no profile.
///
/// # Errors
/// [`ProfileError::AlreadyOpen`] for a handle without the lock (a unit test
/// only); otherwise the errors of the creation.
fn create_new(
    files: &KeyFiles<'_>,
    lock: &mut HeldLock,
    (database_path, typed): (&Path, &str),
    (seed, request): (&Seed, (Option<DeviceId>, bool)),
    environment: &Environment,
) -> Result<Unlocked, ProfileError> {
    // The key files of a new profile are written under its lock (spec section
    // 3.15.7, "Order"). A handle without the lock (only the play of a second
    // process in a unit test) creates nothing: another handle holds the file.
    let (root_key, database) = match lock {
        HeldLock::Held(creation_lock) => create(
            files,
            creation_lock,
            typed,
            seed,
            request,
            database_path,
            environment,
        )?,
        #[cfg(test)]
        HeldLock::Shared {} => {
            return Err(ProfileError::AlreadyOpen);
        }
    };
    Ok(Unlocked {
        root_key,
        database,
        token: None,
    })
}

/// The refusal of an incomplete creation by an open that never creates (spec section 3.15.7,
/// *Clearing order*), before the key file is read and before any key is derived: the files of a
/// creation or an activation that did not finish are told as their own error and nothing is
/// removed. A profile at the path, a key file whose database moved away and a path with no key
/// file go on to the open as they are.
///
/// # Errors
///
/// [`ProfileError::IncompleteCreation`] for a key file beside its staging database;
/// [`ProfileError::Store`] when a name of the path cannot be read.
fn refuse_an_incomplete_creation(files: &KeyFiles<'_>) -> Result<(), ProfileError> {
    match key_protection::find_a_leftover(files)? {
        Some(IncompleteCreation::KeyFileBesideItsStaging) => Err(ProfileError::IncompleteCreation),
        Some(IncompleteCreation::WithoutKeyFile) | None => Ok(()),
    }
}

/// The clearing of a key file an earlier creation at this path left beside its
/// staging database (spec section 3.15.7, "Lifetime"), for the modes that may
/// create, before the key file is read and before any key is derived: the files
/// decide, never an unlock that failed. A profile at the path (a database file,
/// or a key file whose database moved away) is left to the open as it is, with
/// nothing removed. A handle without the lock (only the play of a second process
/// in a unit test) clears nothing.
///
/// # Errors
///
/// [`ProfileError::Store`] when the clearing failed: the creation is refused with
/// nothing created.
fn clear_before_a_creation(
    files: &KeyFiles<'_>,
    lock: &mut HeldLock,
    environment: &Environment,
) -> Result<(), ProfileError> {
    match lock {
        HeldLock::Held(held) => {
            key_protection::clear_a_leftover_key_file(files, held, environment)?;
            Ok(())
        }
        #[cfg(test)]
        HeldLock::Shared {} => Ok(()),
    }
}
