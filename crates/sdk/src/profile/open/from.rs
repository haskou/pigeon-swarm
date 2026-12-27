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

use pigeon_core::history::settings::HistorySettings;
use pigeon_core::outbox::settings::OutboxSettings;
use pigeon_crypto::account::AccountId;
use pigeon_key_protection::{
    handle::RootKeyHandle,
    held_lock::FileLock,
    open::{self, Creation, OpenIntent, Opened, clean_up_after_open},
    password::password_text,
};
use pigeon_store::{
    contact_device_notices,
    database::Database,
    key_files::{FileSystem, KeyFiles},
    own_device_notices,
};

use crate::profile::{
    IntroAnswers, ListsFetched, OpenMode, OpenRequest, Profile, ProfileError, ReadingNodes,
    RetentionSchedule, SeenSweep,
    capability::{DeviceSigner, Vault},
    devices::{
        device_id, own_observation::EventHub, own_records, own_revoked_rows,
        revocation_reach::RefusedLists, rotation_schedule::CoreRotationDelay,
    },
    directory::{
        contact_device_notices::ContactDeviceNotices, contact_sweep::ContactSweep,
        name_changes::NameChanges, queue_drop::QueueDrop,
    },
    environment::Environment,
    network_use::NewUses,
    open::staging::{self, CreatedBy, StagedDevice},
    own_mailbox_reads::EmptyReads,
    prekeys::{BundleOnItsWay, mark_held_ids_used},
    stored_seed::SeedSource,
};

impl Profile {
    /// As [`Profile::open_in_as`], with the seed from `source`: the caller's or
    /// the one the profile keeps (spec section 3.13.10, A27); only a caller's
    /// seed can create a profile. `lock` is the profile lock of
    /// `database_path`, taken or handed over (ADR 0025 section 2.8.5) before
    /// any file is read; the profile keeps it. The cryptographic self-test comes
    /// first (ADR 0001 section 2.15), so a program that never ran the start-up
    /// guards reads and writes no key with faulty code.
    pub(in crate::profile) fn open_from(
        mut lock: Box<dyn FileLock>,
        database_path: &Path,
        password: &[u8],
        source: SeedSource<'_>,
        request: OpenRequest,
        file_system: &dyn FileSystem,
        environment: &Environment,
    ) -> Result<Self, ProfileError> {
        pigeon_crypto::self_test::run()?;
        let typed = password_text(password)?;
        let files = KeyFiles::with_kdf_cost(database_path, file_system, environment.kdf_cost())?;
        let unlocked = unlock_or_create(
            &files,
            &mut *lock,
            database_path,
            typed,
            source,
            request,
            environment,
        )
        .map_err(|error| error.naming_the_refused_character(password))?;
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
        mut lock: Box<dyn FileLock>,
        files: &KeyFiles<'_>,
        unlocked: Opened,
        database_path: &Path,
        source: SeedSource<'_>,
        request: OpenRequest,
        environment: &Environment,
    ) -> Result<Self, ProfileError> {
        let OpenRequest {
            device_id: requested,
            mode,
        } = request;
        let Opened {
            key,
            database,
            token,
            protection,
        } = unlocked;
        // Bound before the device state is drawn, so a seed of another account
        // is refused with nothing written for it; the stored seed is opened
        // and checked against the binding here too (spec section 3.13.10, A27).
        let account_id = key.check_open_account(&database, source.caller())?;
        // Before anything else is read or drawn: a profile that is not yet a
        // usable identity opens for the recovery that made it and for nobody
        // else. `CreateNew` is that recovery, at the profile it just made: it
        // refuses a path that holds one.
        match mode {
            OpenMode::OpenUnconfirmed | OpenMode::CreateNew => {}
            OpenMode::OpenOrCreate
            | OpenMode::OpenExisting
            | OpenMode::OpenExistingTryingAnyway => {
                own_records::listing::refuse_unconfirmed_listing(&database)?;
            }
        }
        let device_id = device_id::check_held(&database, requested)?;
        let device = key.load_or_create_device_state(&database)?;
        // The one place a `Vault` is made, after the device state proved the
        // root key (ADR 0028 section 2.5.1).
        let vault = Vault::new(key);
        // After the device state: it proves the root key, so a held set that
        // does not open is a mismatch of ids, not a wrong password.
        mark_held_ids_used(&database, &vault, device.registration_id(), device_id)?;
        // The sweep drops queued copies with the defaults of the outbox, which
        // a profile holds until a setting is made: the settings only bound the
        // status records the drop leaves.
        let outbox_settings = OutboxSettings::default();
        let queue_drop = QueueDrop::at(outbox_settings, environment.wall_clock_handle().as_ref());
        read_notices_and_sweep(&database, &account_id, &queue_drop)?;
        clean_up_after_open(files, &mut *lock, token, &environment.ports());
        Ok(Self {
            signer: DeviceSigner::new(device),
            linking: environment.linking(),
            device_id,
            account_id,
            database_path: database_path.to_path_buf(),
            kdf_cost: environment.kdf_cost(),
            key_store: environment.key_store(),
            protection,
            wall_clock: environment.wall_clock_handle(),
            timer: environment.timer_handle(),
            rotation_delay: Mutex::new(CoreRotationDelay::default()),
            outbox_settings: Mutex::new(outbox_settings),
            history_settings: Mutex::new(HistorySettings::default()),
            database,
            admission_in_flight: Arc::default(),
            events: EventHub::new(),
            lists_fetched: ListsFetched::default(),
            intro_answers: IntroAnswers::default(),
            seen_sweep: SeenSweep::default(),
            contact_sweep: ContactSweep::default(),
            reading_nodes: ReadingNodes::default(),
            empty_reads: EmptyReads::default(),
            new_uses: NewUses::default(),
            bundle_on_its_way: BundleOnItsWay::default(),
            refused_lists: RefusedLists::default(),
            history_retention_schedule: RetentionSchedule::default(),
            contact_device_notices: ContactDeviceNotices::of_a_new_open(),
            name_changes: NameChanges::new(),
            vault,
            lock: Mutex::new(lock),
        })
    }
}

/// The layout checks of the own-device notices and of the notices of the
/// contacts, and the sweep of the rows of revoked own keys, from the store only,
/// before the profile is returned and the key files are cleaned up. The rows of
/// the contacts are swept after the open (`directory/contact_sweep.rs`): their
/// number has no cap. Errors: the store errors of a read or of the sweep.
fn read_notices_and_sweep(
    database: &Database,
    account_id: &AccountId,
    queue_drop: &QueueDrop,
) -> Result<(), ProfileError> {
    // The open reads the layout of the notices record and no key (ADR 0028
    // section 2.10): a record whose layout does not decode refuses the open. The
    // pending notices are read when the stream is taken or listed, from the
    // store only (ADR 0027 section 2.4).
    own_device_notices::check_notices_layout(database)?;
    // The notices about contact devices too: a stranger can fill them, and
    // no key of theirs is checked here. A record of no contact refuses the open.
    contact_device_notices::check_notices_layout(database)?;
    // The sessions and grants of every key the own lists hold as revoked go
    // before the profile is returned: no send to a sibling and no receive from
    // one can meet one (ADR 0011 section 2.6 point 6.5; the transaction of an
    // observation covers the rest).
    own_revoked_rows::sweep_own(database, account_id, queue_drop)?;
    Ok(())
}

/// The first half of an open: unlocks the key files that are there or, for a
/// mode that may create and a caller's seed, creates the profile; the clearing
/// of an earlier creation and the refusal of an incomplete one are the key
/// protection's. The files decide, never a failed unlock. Errors: those of the
/// unlock and creation.
pub(in crate::profile) fn unlock_or_create(
    files: &KeyFiles<'_>,
    lock: &mut dyn FileLock,
    database_path: &Path,
    typed: &str,
    source: SeedSource<'_>,
    request: OpenRequest,
    environment: &Environment,
) -> Result<Opened, ProfileError> {
    let OpenRequest { mode, device_id } = request;
    let intent = match mode {
        OpenMode::OpenOrCreate => OpenIntent::OpenOrCreate,
        OpenMode::CreateNew => OpenIntent::CreateNew,
        OpenMode::OpenExisting | OpenMode::OpenUnconfirmed => OpenIntent::OpenExisting,
        OpenMode::OpenExistingTryingAnyway => OpenIntent::OpenExistingTryingAnyway,
    };
    let staged = StagedDevice {
        device_id: device_id::of_a_new_profile(device_id)?,
        created_by: created_by(mode),
    };
    let records = |database: &Database, key: &RootKeyHandle| match source.caller() {
        Some(seed) => staging::write_records(database, staged, key, seed),
        None => Ok(()),
    };
    let creation = source.caller().map(|seed| Creation {
        seed,
        records: &records,
    });
    Ok(open::unlock_or_create(
        files,
        lock,
        database_path,
        typed,
        intent,
        creation.as_ref(),
        &environment.ports(),
    )?)
}

/// What makes the profile an open creates: only `OpenMode::CreateNew` is the
/// recovery.
const fn created_by(mode: OpenMode) -> CreatedBy {
    match mode {
        OpenMode::CreateNew => CreatedBy::Recovery,
        OpenMode::OpenOrCreate
        | OpenMode::OpenExisting
        | OpenMode::OpenExistingTryingAnyway
        | OpenMode::OpenUnconfirmed => CreatedBy::Open,
    }
}

#[cfg(test)]
mod self_test_tests;
