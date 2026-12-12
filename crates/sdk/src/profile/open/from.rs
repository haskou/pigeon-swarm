// SPDX-License-Identifier: AGPL-3.0-only
//! The one function under every entry that opens or creates a profile:
//! [`Profile::open_from`] unlocks or creates the key files (`unlock_or_create`)
//! and then binds the database to the account, reads the state of the device
//! and builds the [`Profile`] (`finish_open`), in the order of ADR 0028 section
//! 2.5.8.

use std::{path::Path, sync::Mutex};

use pigeon_core::history::settings::HistorySettings;
use pigeon_core::outbox::settings::OutboxSettings;
use pigeon_crypto::{
    account::AccountId,
    local_protection::{RootKey, UnlockedKind, protection::Protection},
    seed::Seed,
};
use pigeon_store::{
    database::Database,
    device_state::DeviceState,
    error::{KeyFileError, StoreError},
    key_files::{FileSystem, IncompleteCreation, KeyFiles},
};

use crate::profile::{
    IntroAnswers, ListsFetched, OpenMode, OpenRequest, Profile, ProfileError, ReadingNodes,
    RetentionSchedule, SeenSweep,
    capability::{DeviceSigner, Vault},
    create::{NewDevice, create},
    devices::{
        device_id, own_observation::EventHub, own_records, own_revoked_rows,
        rotation_schedule::CoreRotationDelay,
    },
    directory::{contact_device_notices::ContactEventHub, queue_drop::QueueDrop, revoked_rows},
    environment::Environment,
    held_lock::HeldLock,
    key_protection,
    key_unlock::{remove_other_locators, unlock},
    open::staging::CreatedBy,
    prekeys::mark_held_ids_used,
    stored_seed::{self, SeedSource},
};

/// What the unlock or the creation hands to the rest of the open: the root key,
/// the open database, the token of the unlock that opened (`None` for a
/// profile just created, which has no stray locator to remove) and the
/// protection of the wrap whose tag verified in this process.
struct Unlocked {
    root_key: RootKey,
    database: Database,
    token: Option<UnlockedKind>,
    protection: Protection,
}

impl Profile {
    /// As [`Profile::open_in_as`], with the seed from `source`: the caller's or
    /// the one the profile keeps (spec section 3.13.10, A27); only a caller's
    /// seed can create a profile. `lock` is the profile lock of
    /// `database_path`, taken or handed over (ADR 0025 section 2.8.5) before
    /// any file is read; the profile keeps it.
    pub(in crate::profile) fn open_from(
        mut lock: HeldLock,
        database_path: &Path,
        password: &[u8],
        source: SeedSource<'_>,
        request: OpenRequest,
        file_system: &dyn FileSystem,
        environment: &Environment,
    ) -> Result<Self, ProfileError> {
        let typed = std::str::from_utf8(password).map_err(|_| ProfileError::PasswordEncoding)?;
        let files = KeyFiles::with_kdf_cost(database_path, file_system, environment.kdf_cost())?;
        let unlocked = unlock_or_create(
            &files,
            &mut lock,
            database_path,
            typed,
            source,
            request,
            environment,
        )?;
        Self::finish_open(
            lock,
            &files,
            unlocked,
            database_path,
            source,
            request,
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
        database_path: &Path,
        source: SeedSource<'_>,
        request: OpenRequest,
        environment: &Environment,
    ) -> Result<Self, ProfileError> {
        let OpenRequest {
            device_id: requested,
            mode,
        } = request;
        let Unlocked {
            root_key,
            database,
            token,
            protection,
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
        // The one place a `Vault` is made, after the device state proved the
        // root key (ADR 0028 section 2.5.1).
        let vault = Vault::new(root_key);
        // After the device state: it proves the root key, so a held set that
        // does not open is a mismatch of ids, not a wrong password.
        mark_held_ids_used(&database, &vault, device.registration_id(), device_id)?;
        // The sweeps drop queued copies with the defaults of the outbox, which
        // a profile holds until a setting is made: the settings only bound the
        // status records the drop leaves.
        let outbox_settings = OutboxSettings::default();
        let queue_drop = QueueDrop::at(outbox_settings, environment.wall_clock_handle().as_ref());
        let (events, contact_events) = read_notices_and_sweep(&database, &account_id, &queue_drop)?;
        clean_up_key_files(files, &mut lock, token, environment);
        Ok(Self {
            signer: DeviceSigner::new(device),
            linking: environment.linking(),
            device_id,
            account_id,
            database_path: database_path.to_path_buf(),
            kdf_cost: environment.kdf_cost(),
            protection,
            wall_clock: environment.wall_clock_handle(),
            timer: environment.timer_handle(),
            rotation_delay: Mutex::new(CoreRotationDelay::default()),
            outbox_settings: Mutex::new(outbox_settings),
            history_settings: Mutex::new(HistorySettings::default()),
            database,
            events,
            lists_fetched: ListsFetched::default(),
            intro_answers: IntroAnswers::default(),
            seen_sweep: SeenSweep::default(),
            reading_nodes: ReadingNodes::default(),
            history_retention_schedule: RetentionSchedule::default(),
            contact_events,
            vault,
            _lock: lock,
        })
    }
}

/// The notices reported at every unlock and the sweeps of revoked rows, from
/// the store only, before the profile is returned and the key files are cleaned
/// up; returns the two event hubs. Errors: the store errors of a read or a
/// sweep.
fn read_notices_and_sweep(
    database: &Database,
    account_id: &AccountId,
    queue_drop: &QueueDrop,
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
    revoked_rows::sweep(database, queue_drop)?;
    // The same for the keys the own lists hold as revoked: a sibling that
    // was revoked keeps no session and no grant here either (point 6 for an
    // owner device; the transaction of an observation covers the rest).
    own_revoked_rows::sweep_own(database, account_id, queue_drop)?;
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

/// The first half of an open: unlocks the key files that are there or, for a
/// mode that may create and a caller's seed, creates the profile; a creation
/// first clears an earlier one's key file (`clear_before_a_creation`), a mode
/// that never creates refuses it (`refuse_an_incomplete_creation`). The files
/// decide, never a failed unlock. Errors: those of the unlock and creation.
fn unlock_or_create(
    files: &KeyFiles<'_>,
    lock: &mut HeldLock,
    database_path: &Path,
    typed: &str,
    source: SeedSource<'_>,
    request: OpenRequest,
    environment: &Environment,
) -> Result<Unlocked, ProfileError> {
    let OpenRequest { mode, .. } = request;
    match mode {
        OpenMode::OpenOrCreate | OpenMode::CreateNew => {
            clear_before_a_creation(files, lock, environment)?;
        }
        OpenMode::OpenExisting | OpenMode::OpenUnconfirmed => refuse_an_incomplete_creation(files)?,
    }
    match files.read_for_unlock() {
        Ok(_) if mode == OpenMode::CreateNew => Err(ProfileError::AlreadyExists),
        Ok((key_file, locator)) => {
            #[expect(
                clippy::disallowed_methods,
                reason = "lifecycle set: the one call of the unlock, which returns the root key (ADR 0028 section 2.5.5, holder 2)"
            )]
            let (root_key, database, token) = unlock(
                files,
                lock,
                &key_file,
                locator.as_ref(),
                typed,
                database_path,
                environment,
            )?;
            Ok(Unlocked {
                root_key,
                database,
                token: Some(token),
                protection: token.protection(),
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
            let new_device = NewDevice {
                requested: request.device_id,
                created_by: created_by(mode),
            };
            create_new(
                files,
                lock,
                database_path,
                typed,
                seed,
                new_device,
                environment,
            )
        }
        Err(error) => Err(error.into()),
    }
}

/// The creation of a new profile under the lock of its path, for the arm of
/// [`unlock_or_create`] that found no profile. Errors: `AlreadyOpen` for a
/// handle without the lock (a unit test only), else those of the creation.
fn create_new(
    files: &KeyFiles<'_>,
    lock: &mut HeldLock,
    database_path: &Path,
    typed: &str,
    seed: &Seed,
    new_device: NewDevice,
    environment: &Environment,
) -> Result<Unlocked, ProfileError> {
    // The key files of a new profile are written under its lock (spec section
    // 3.15.7, "Order"). A handle without the lock (only the play of a second
    // process in a unit test) creates nothing: another handle holds the file.
    #[cfg(test)]
    let HeldLock::Held(creation_lock) = lock else {
        return Err(ProfileError::AlreadyOpen);
    };
    #[cfg(not(test))]
    let HeldLock::Held(creation_lock) = lock;
    #[expect(
        clippy::disallowed_methods,
        reason = "lifecycle set: the one call of the creation, which returns the root key (ADR 0028 section 2.5.5, holder 2)"
    )]
    let (root_key, database, protection) = create(
        files,
        creation_lock,
        typed,
        seed,
        new_device,
        database_path,
        environment,
    )?;
    Ok(Unlocked {
        root_key,
        database,
        token: None,
        protection,
    })
}

/// What makes the profile an open creates: only `OpenMode::CreateNew` is the
/// recovery.
const fn created_by(mode: OpenMode) -> CreatedBy {
    match mode {
        OpenMode::CreateNew => CreatedBy::Recovery,
        OpenMode::OpenOrCreate | OpenMode::OpenExisting | OpenMode::OpenUnconfirmed => {
            CreatedBy::Open
        }
    }
}

/// Refuses an incomplete creation for an open that never creates (spec section
/// 3.15.7, "Clearing order"), before the key file is read: the files of an
/// unfinished creation are told as their own error and nothing is removed. A
/// profile, a key file whose database moved and a path with no key file go on.
/// Errors: [`ProfileError::IncompleteCreation`], [`ProfileError::Store`].
fn refuse_an_incomplete_creation(files: &KeyFiles<'_>) -> Result<(), ProfileError> {
    match key_protection::find_a_leftover(files)? {
        Some(IncompleteCreation::KeyFileBesideItsStaging) => Err(ProfileError::IncompleteCreation),
        Some(IncompleteCreation::WithoutKeyFile) | None => Ok(()),
    }
}

/// Clears a key file an earlier creation left beside its staging database (spec
/// section 3.15.7, "Lifetime") for the modes that may create, before the key
/// file is read: the files decide, never an unlock that failed. A profile at
/// the path is left as it is; a handle without the lock clears nothing. Errors:
/// [`ProfileError::Store`] when the clearing failed, with nothing created.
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
