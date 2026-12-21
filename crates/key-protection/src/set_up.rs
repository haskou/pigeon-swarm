// SPDX-License-Identifier: AGPL-3.0-only
//! The key files of a new profile, and of a linked device at its activation
//! (ADR 0008 section 2.10, steps 1 to 5).
//!
//! The T1 chain runs under one borrow of the profile lock: the store prepares
//! the item name, the attempt list records it durably, the crypto call stores
//! the value and wraps the root key, the staging database is built, and the
//! key-file write consumes the attempt. No caller builds a name or a locator:
//! the 160-byte name comes only from the store's prepare. No step after the
//! record removes anything: on any error the attempt is dropped, its entry
//! stays, and the next clean-up removes the item. The files and the undoing are
//! the staged creation ([`create_staged`]). The explicit password-only choice
//! ([`FirstRunChoice`]) falls to T2 only after a refusal that wrote nothing but
//! the attempt entry; never once the T1 key file began, never on a hardware
//! answer, never on a store that answers.

use pigeon_crypto::{
    error::LocalProtectionError,
    local_protection::{
        RootKey, WrappedRootKey, create_password_only_with_seed,
        database_key::{DatabaseKey, WrappedDatabaseKey, create_database_key},
        factor_modes::os_keychain::{create_with_os_keychain, rewrap_onto_os_keychain},
        protection::Protection,
    },
    password::Password,
    seed::Seed,
};
use pigeon_platform::{keystore::RecordedAttempt, profile_lock::ProfileLock};
use pigeon_store::{
    database::Database,
    error::StoreError,
    key_files::{KeyFile, KeyFiles},
};

use crate::{
    clean_up::clean_up_under_lock,
    error::KeyProtectionError,
    handle::RootKeyHandle,
    ports::Ports,
    staged::{KeyFileTier, NewKeys, create_staged},
    tier::{FirstRunChoice, ResolvedTier, first_run_tier},
};
use pigeon_key_protection_charter::KeyProtectionCharter;

mod failure;

use failure::{
    TierFailure, failure_of_the_crypto_call, failure_of_the_record, failure_of_the_store,
    tier_failure,
};

/// What a creation writes into its staging database with the handle of the root
/// key it made: the records the new profile holds from its first moment.
pub type StagingRecords<'a> = &'a dyn Fn(&Database, &RootKeyHandle) -> Result<(), StoreError>;

/// Makes the keys of a new profile at the tier of the selection and the choice
/// of `ports` (ADR 0008 section 2.3 rule 3), builds its staging database,
/// writes its key file and promotes it through [`create_staged`]; the caller
/// refused a database file and cleared an earlier attempt. Errors:
/// [`KeyProtectionError::Protection`], `KeyStoreSetUp`, `AlreadyExists`.
pub(crate) fn write_new_key_files(
    files: &KeyFiles<'_>,
    lock: &mut ProfileLock,
    password: &Password,
    seed: &Seed,
    records: StagingRecords<'_>,
    ports: &Ports<'_>,
) -> Result<NewKeys, KeyProtectionError> {
    let choice = ports.first_run_choice;
    match first_run_tier(ports, choice)? {
        ResolvedTier::PasswordOnly => create_on_t2(files, lock, password, seed, records, ports),
        ResolvedTier::OsKeychain => {
            match create_on_t1(files, lock, password, seed, records, ports) {
                Ok(made) => Ok(made),
                // Nothing but the attempt entry was written, and the staged
                // creation removed the staging database of the T1 keys.
                Err(TierFailure::Refused(_))
                    if choice == FirstRunChoice::PasswordOnlyIfStoreCannotAnswer =>
                {
                    create_on_t2(files, lock, password, seed, records, ports)
                }
                Err(TierFailure::Refused(error) | TierFailure::Failed(error)) => Err(error),
            }
        }
    }
}

/// The T1 creation of a new profile: [`write_t1`] makes the keys, the staged
/// creation does the rest.
fn create_on_t1(
    files: &KeyFiles<'_>,
    lock: &mut ProfileLock,
    password: &Password,
    seed: &Seed,
    records: StagingRecords<'_>,
    ports: &Ports<'_>,
) -> Result<NewKeys, TierFailure> {
    create_staged(
        files,
        lock,
        ports,
        |lock| write_t1(files, lock, password, seed, ports),
        |database, made| records(database, &made.key),
    )
    .map_err(tier_failure)
}

/// The T2 creation of a new profile: [`write_t2`] makes the keys, the staged
/// creation does the rest.
fn create_on_t2(
    files: &KeyFiles<'_>,
    lock: &mut ProfileLock,
    password: &Password,
    seed: &Seed,
    records: StagingRecords<'_>,
    ports: &Ports<'_>,
) -> Result<NewKeys, KeyProtectionError> {
    create_staged(
        files,
        lock,
        ports,
        |_| write_t2(password, seed, ports),
        |database, made| records(database, &made.key),
    )
    .map_err(|failure| match tier_failure(failure) {
        TierFailure::Refused(error) | TierFailure::Failed(error) => error,
    })
}

/// The root key of a new device's draft, its password-only wrap and the
/// protection of that wrap (ADR 0025 section 2.8.5): the draft holds no
/// credential-store item, so a link on T1 re-wraps it at activation
/// ([`begin_linked_t1`]).
pub(crate) fn draft_root_key(
    password: &Password,
    seed: &Seed,
    ports: &Ports<'_>,
) -> Result<(RootKey, WrappedRootKey, Protection), LocalProtectionError> {
    let made = ports.with(|unlock_environment| {
        create_password_only_with_seed(
            password,
            seed,
            ports.wall_clock,
            unlock_environment,
            &KeyProtectionCharter::mint(),
        )
    })?;
    Ok(made)
}

/// The keys of a T2 key file: the password-only wrap of a new root key and its
/// database key, for the key file the staged creation creates exclusively beside
/// the staging database.
fn write_t2(
    password: &Password,
    seed: &Seed,
    ports: &Ports<'_>,
) -> Result<(KeyFileTier<'static>, NewKeys), TierFailure> {
    let before = |error: KeyProtectionError| TierFailure::Failed(error);
    let made = draft_root_key(password, seed, ports);
    let (root_key, wrapped_root_key, protection) = made.map_err(|error| before(error.into()))?;
    let (database_key, wrapped_database_key) =
        create_database_key(&root_key).map_err(|error| before(error.into()))?;
    let key_file = KeyFile {
        root_key: wrapped_root_key,
        database_key: wrapped_database_key,
    };
    Ok((
        KeyFileTier::PasswordOnly { key_file },
        NewKeys {
            key: RootKeyHandle::new(root_key),
            database_key,
            protection,
        },
    ))
}

/// The T1 chain of a new profile (ADR 0008 section 2.10, Order: `prepare_locator`,
/// `record_attempt`, the T1 wrap and the database key), under one borrow of `lock`
/// that the recorded attempt keeps until the key file is written by the staged
/// creation.
fn write_t1<'lock>(
    files: &KeyFiles<'_>,
    lock: &'lock mut ProfileLock,
    password: &Password,
    seed: &Seed,
    ports: &Ports<'_>,
) -> Result<(KeyFileTier<'lock>, NewKeys), TierFailure> {
    // P2: the entries an earlier attempt at this path left, before the record
    // takes a slot of the list. There is no key file on this branch.
    clean_up_under_lock(files, lock, ports);
    let attempt = record_an_attempt(files, lock, ports)?;
    let store = ports.os_keychain.source();
    let created = ports.with(|unlock_environment| {
        create_with_os_keychain(
            password,
            store,
            attempt,
            seed,
            ports.wall_clock,
            unlock_environment,
            &KeyProtectionCharter::mint(),
        )
    });
    let (root_key, wrapped_root_key, protection, attempt) =
        created.map_err(failure_of_the_crypto_call)?;
    let (database_key, wrapped_database_key) = create_database_key(&root_key)
        .map_err(|error| TierFailure::Failed(KeyProtectionError::from(error)))?;
    let linked = LinkedT1 {
        key_file: KeyFile {
            root_key: wrapped_root_key,
            database_key: wrapped_database_key,
        },
        attempt,
    };
    Ok((
        KeyFileTier::OsKeychain { linked },
        NewKeys {
            key: RootKeyHandle::new(root_key),
            database_key,
            protection,
        },
    ))
}

/// Steps (1) and (2) of the T1 set-up order of ADR 0008 section 2.10: the store
/// prepares a name, and the store of this crate records it under `lock`, which
/// the attempt then holds.
fn record_an_attempt<'lock>(
    files: &KeyFiles<'_>,
    lock: &'lock mut ProfileLock,
    ports: &Ports<'_>,
) -> Result<RecordedAttempt<'lock>, TierFailure> {
    let prepared = ports.os_keychain.source().prepare_locator();
    let prepared = prepared.map_err(failure_of_the_store)?;
    let recorded = files.record_attempt(lock, prepared, &KeyProtectionCharter::mint());
    recorded.map_err(failure_of_the_record)
}

/// The draft of a new device, as its activation hands it to a T1 link: the
/// password-only wrap of its root key, its wrapped database key and its password
/// built for a new wrap (ADR 0025 section 2.8.5).
pub struct DraftKeys<'a> {
    /// The password-only wrap the draft made.
    pub root_key: &'a WrappedRootKey,
    /// The database key the draft sealed its records under, wrapped under the
    /// root key.
    pub database_key: &'a WrappedDatabaseKey,
    /// The password of the draft, built for a new wrap.
    pub password: &'a Password,
}

/// A T1 key file on its way, for a linked device and for a new
/// profile alike: the key file of the wrap and the attempt that holds the
/// profile lock until the key file is written, beside the staging database
/// built under that lock.
pub struct LinkedT1<'lock> {
    key_file: KeyFile,
    attempt: RecordedAttempt<'lock>,
}

/// The tier of an activation and, on T1, its set-up up to the re-wrap (ADR 0008
/// section 2.10): selection, prepared name, record under `lock`, then the T1
/// wrap of the draft's root key; on T2 the draft's password-only wraps. The
/// caller ran the clean-up; the staged creation ([`create_staged`]) takes the
/// result.
///
/// # Errors
/// As `write_new_key_files`, and a draft that does not open.
pub fn begin_linked_t1<'lock>(
    files: &KeyFiles<'_>,
    lock: &'lock mut ProfileLock,
    draft: &DraftKeys<'_>,
    ports: &Ports<'_>,
) -> Result<KeyFileTier<'lock>, KeyProtectionError> {
    let choice = ports.first_run_choice;
    let draft_wraps = || KeyFileTier::PasswordOnly {
        key_file: KeyFile {
            root_key: draft.root_key.clone(),
            database_key: draft.database_key.clone(),
        },
    };
    match first_run_tier(ports, choice)? {
        ResolvedTier::PasswordOnly => Ok(draft_wraps()),
        ResolvedTier::OsKeychain => match rewrap_the_draft(files, lock, draft, ports) {
            Ok(linked) => Ok(KeyFileTier::OsKeychain { linked }),
            Err(TierFailure::Refused(_))
                if choice == FirstRunChoice::PasswordOnlyIfStoreCannotAnswer =>
            {
                Ok(draft_wraps())
            }
            Err(TierFailure::Refused(error) | TierFailure::Failed(error)) => Err(error),
        },
    }
}

/// The record and the T1 re-wrap of the draft's root key (ADR 0008 section 2.10): the key
/// file is built from the wrap and the database key of the token only, and the
/// draft's password-only wrap is never written on T1.
fn rewrap_the_draft<'lock>(
    files: &KeyFiles<'_>,
    lock: &'lock mut ProfileLock,
    draft: &DraftKeys<'_>,
    ports: &Ports<'_>,
) -> Result<LinkedT1<'lock>, TierFailure> {
    let attempt = record_an_attempt(files, lock, ports)?;
    let store = ports.os_keychain.source();
    let rewrapped = ports.with(|unlock_environment| {
        rewrap_onto_os_keychain(
            draft.root_key,
            draft.database_key,
            draft.password,
            store,
            attempt,
            ports.wall_clock,
            unlock_environment,
            &KeyProtectionCharter::mint(),
        )
    });
    let token = rewrapped.map_err(failure_of_the_crypto_call)?;
    let key_file = KeyFile {
        root_key: token.wrap().clone(),
        database_key: token.database_key().clone(),
    };
    let attempt = token.into_attempt(&KeyProtectionCharter::mint());
    Ok(LinkedT1 { key_file, attempt })
}

impl LinkedT1<'_> {
    /// The staging database of a T1 creation or activation, created under the
    /// lock the attempt holds (ADR 0008 section 2.10). Errors as the store
    /// call.
    pub(crate) fn create_staging_database(
        &mut self,
        files: &KeyFiles<'_>,
        key: &DatabaseKey,
    ) -> Result<Database, StoreError> {
        files.create_staging_database_for_attempt(
            &mut self.attempt,
            key,
            &KeyProtectionCharter::mint(),
        )
    }

    /// The T1 locator and the key file of a T1 creation or activation; the
    /// borrow of the lock ends here. Errors as `KeyFiles::create_t1`.
    pub(crate) fn write_key_files(self, files: &KeyFiles<'_>) -> Result<(), StoreError> {
        files.create_t1(self.attempt, &self.key_file, &KeyProtectionCharter::mint())
    }
}
