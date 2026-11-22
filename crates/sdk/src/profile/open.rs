// SPDX-License-Identifier: AGPL-3.0-only
//! The open chain of a [`Profile`]: [`Profile::open_or_create`] and the
//! entries under it, down to the one function that unlocks or creates the key
//! files and binds the database (see the documentation of the [`profile`](super)
//! module for the steps). Kept out of `profile.rs` to keep that file under the
//! size limit.

use std::{
    path::Path,
    sync::{Arc, Mutex},
};

use pigeon_crypto::{device::DeviceId, kdf::UnlockBudget, seed::Seed};
use pigeon_platform::clock::SystemClock;
use pigeon_store::{
    device_state::DeviceState,
    error::{KeyFileError, StoreError},
    key_files::{FileSystem, KeyFiles, PlatformFiles},
};

use super::{
    IntroAnswers, ListsFetched, OpenMode, Profile, ProfileError,
    create::create,
    environment::{DraftEnvironment, Environment},
    error,
    held_lock::HeldLock,
    held_prekeys::mark_held_ids_used,
    key_protection,
    key_unlock::{remove_other_locators, unlock},
    pending_publication::wipe_retired_prekeys,
    stored_seed::{self, SeedSource},
};
use crate::linking::OwnLinking;
use crate::profile::devices::own_observation::EventHub;
use crate::profile::{
    devices::{device_id, own_records, own_revoked_rows, rotation_schedule::RotationDelay},
    directory::{contact_device_notices::ContactEventHub, revoked_rows},
};

impl Profile {
    /// Opens the profile whose database is the file `database_path`, or creates
    /// it when it has no key file yet (see the documentation of the [`profile`](super) module).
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
        Self::open_or_create_in(
            database_path,
            password,
            seed_bytes,
            &DraftEnvironment::for_open(),
        )
    }

    /// As [`Profile::open_or_create`], in `environment`: the profile is created
    /// or opened, and keeps every later read and write of its key files, at
    /// the Argon2id cost of `environment` ([`DraftEnvironment::with_kdf_cost`]).
    /// [`Profile::open_or_create`] is this call with
    /// [`DraftEnvironment::for_open`]; a product build has no other cost to
    /// give, and a test file passes the test cost of `pigeon-crypto`.
    ///
    /// # Errors
    /// As [`Profile::open_or_create`]. At the product cost
    /// ([`KdfCost::PRODUCTION`](pigeon_crypto::kdf::cost::KdfCost::PRODUCTION))
    /// a key file written at the test cost is refused as a malformed key file
    /// ([`ProfileError::Store`]) before any key is derived.
    pub fn open_or_create_in(
        database_path: &Path,
        password: &[u8],
        seed_bytes: &[u8],
        environment: &DraftEnvironment,
    ) -> Result<Self, ProfileError> {
        #[expect(
            clippy::disallowed_methods,
            reason = "reviewed site (spec section 3.4.3): an open entry parses the seed its caller passes, once"
        )]
        let seed = Seed::from_provisioning(seed_bytes)?;
        Self::open_in(
            database_path,
            password,
            &seed,
            &PlatformFiles,
            environment.environment(),
        )
    }

    /// As [`Profile::open_or_create`], with a linking state that reads `clock`
    /// and times the wait for a reply (value LV10 of ADR 0025) on `monotonic`
    /// instead of the platform clocks: for a test that moves time by hand. The
    /// clocks are chosen here, before the profile exists, so no handle of the
    /// linking state can come from an earlier state: the profile has no call
    /// that replaces its one state afterwards (rule A1 of ADR 0025 section
    /// 2.8.4). `MonotonicClock` is sealed (PS-765), so a product build accepts
    /// only the clocks of `pigeon-platform`.
    ///
    /// # Errors
    /// As [`Profile::open_or_create`].
    pub fn open_or_create_on_clocks(
        database_path: &Path,
        password: &[u8],
        seed_bytes: &[u8],
        clock: Arc<dyn pigeon_crypto::clock::Clock>,
        monotonic: Arc<dyn pigeon_crypto::local_protection::MonotonicClock>,
    ) -> Result<Self, ProfileError> {
        Self::open_or_create_on_clocks_in(
            database_path,
            password,
            seed_bytes,
            clock,
            monotonic,
            &DraftEnvironment::for_open(),
        )
    }

    /// As [`Profile::open_or_create_on_clocks`], in `environment` (as
    /// [`Profile::open_or_create_in`]).
    ///
    /// # Errors
    /// As [`Profile::open_or_create_in`].
    pub fn open_or_create_on_clocks_in(
        database_path: &Path,
        password: &[u8],
        seed_bytes: &[u8],
        clock: Arc<dyn pigeon_crypto::clock::Clock>,
        monotonic: Arc<dyn pigeon_crypto::local_protection::MonotonicClock>,
        environment: &DraftEnvironment,
    ) -> Result<Self, ProfileError> {
        let mut profile =
            Self::open_or_create_in(database_path, password, seed_bytes, environment)?;
        // The profile is a local of this call: nothing has borrowed or cloned
        // its state yet, so none survives this assignment.
        profile.linking = OwnLinking::new(clock, monotonic);
        Ok(profile)
    }

    /// As [`Profile::open_or_create`], with `budget` as the unlock time budget of
    /// the raise of the stored Argon2id memory cost (ADR 0002 section 2.5 step
    /// 3): a raised cost must keep the measured derivation time, scaled to it,
    /// within `budget`. [`Profile::open_or_create`] is this call with
    /// [`UnlockBudget::DEFAULT`].
    ///
    /// The budget is a value of the validated configuration, so the caller gets
    /// it from [`UnlockBudget::new`], which refuses anything outside 250 to 3000
    /// ms. It only moves the point where the raise stops: the floor of 256 MiB is
    /// never lowered, and the other limits of the raise (total RAM, free RAM, the
    /// cap) are the same. Every other entry of a profile keeps the default
    /// budget.
    ///
    /// # Errors
    /// As [`Profile::open_or_create`].
    pub fn open_or_create_with_budget(
        database_path: &Path,
        password: &[u8],
        seed_bytes: &[u8],
        budget: UnlockBudget,
    ) -> Result<Self, ProfileError> {
        #[expect(
            clippy::disallowed_methods,
            reason = "reviewed site (spec section 3.4.3): an open entry parses the seed its caller passes, once"
        )]
        let seed = Seed::from_provisioning(seed_bytes)?;
        Self::open_in(
            database_path,
            password,
            &seed,
            &PlatformFiles,
            &Environment::for_open_with(budget),
        )
    }

    /// As [`Profile::open_or_create`], over the given file system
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
    pub(super) fn open_from(
        mut lock: HeldLock,
        (database_path, password): (&Path, &[u8]),
        source: SeedSource<'_>,
        request: (Option<DeviceId>, OpenMode),
        file_system: &dyn FileSystem,
        environment: &Environment,
    ) -> Result<Self, ProfileError> {
        let (requested, mode) = request;
        let typed = std::str::from_utf8(password).map_err(|_| ProfileError::PasswordEncoding)?;
        let files = KeyFiles::with_kdf_cost(database_path, file_system, environment.kdf_cost())?;
        if matches!(mode, OpenMode::OpenOrCreate | OpenMode::CreateNew) {
            clear_before_a_creation(&files, &mut lock, environment)?;
        }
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
            Err(StoreError::KeyFile(KeyFileError::NoProfile))
                if matches!(mode, OpenMode::OpenExisting | OpenMode::OpenUnconfirmed) =>
            {
                return Err(StoreError::KeyFile(KeyFileError::NoProfile).into());
            }
            Err(StoreError::KeyFile(KeyFileError::NoProfile)) => {
                let seed = source
                    .caller()
                    .ok_or(StoreError::KeyFile(KeyFileError::NoProfile))?;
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
        // Right after: a wiped id is a used id first, so it is never drawn
        // again; and before the key files are cleaned up, so a refused open
        // leaves them as it found them (spec section 1, decision row "Re-sign
        // window and publication exits": the old batch keys are wiped at open).
        wipe_retired_prekeys(
            &database,
            (&root_key, device.registration_id(), device_id),
            environment.wall_clock(),
        )?;
        // The pending notices are reported at every unlock, before any network
        // request (ADR 0027 section 2.4); read from the store only.
        let events = EventHub::at_unlock(&database)?;
        // The notices of removed contact devices too, from the store only (ADR
        // 0011 section 2.6, merge list, point 6.6).
        let contact_events = ContactEventHub::at_unlock(&database)?;
        // The sessions of every key a contact holds as revoked go before the
        // profile is returned: no send or receive can meet one (ADR 0011 section
        // 2.6 point 6.5, PS-348). Still before the key files are cleaned up.
        revoked_rows::sweep(&database)?;
        // The same for the keys the own lists hold as revoked: a sibling that
        // was revoked keeps no session and no grant here either (point 6 for an
        // owner device; the transaction of an observation covers the rest).
        own_revoked_rows::sweep_own(&database, &account_id)?;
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
