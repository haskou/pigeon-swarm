// SPDX-License-Identifier: AGPL-3.0-only
//! The key files of a new profile, and of a linked device at its activation
//! (ADR 0008 section 2.10 [PS-966] steps 1 to 5; holder SL-HOLD-PS959-r3 A3 to
//! A5).
//!
//! The T1 chain runs under one borrow of the profile lock: the store prepares
//! the name of the item, the store of this crate records it durably in the
//! attempt list of the path (the record mints the attempt, which holds the
//! lock), the crypto call stores the value under that name and wraps the root
//! key, the staging database is built under the lock the attempt holds, and the
//! T1 key-file write consumes the attempt. The SDK builds no name
//! and no locator: the 160-byte name comes only from the store's prepare, and the
//! store writes it (crit 6). No step after the record removes anything: on any
//! error the attempt is dropped, its entry stays, and the next clean-up at this
//! path removes the item (crash points c1 to c5).
//!
//! On both tiers the key file of a creation is written only once its staging
//! database is a complete, closed file (spec section 3.15.7, "Order"): the
//! staging database is what proves a key file with no database to be the
//! leftover of a creation, and the store refuses to create one beside a key file.
//!
//! The explicit password-only choice ([`FirstRunChoice`]) falls to T2 in the same
//! call only after a refusal that wrote nothing but the attempt entry (a store
//! that cannot answer now, a full or damaged list, a name already listed or no
//! longer listed, an unusable stale T1 locator); never once the T1 key file began
//! to be written, never on a hardware answer, never on a store that answers.

use pigeon_crypto::{
    error::LocalProtectionError,
    local_protection::{
        RootKey, WrappedRootKey, create_password_only_with_seed,
        database_key::{DatabaseKey, WrappedDatabaseKey, create_database_key},
        factor_modes::os_keychain::{create_with_os_keychain, rewrap_onto_os_keychain},
    },
    password::Password,
    seed::Seed,
};
use pigeon_platform::{keystore::RecordedAttempt, profile_lock::ProfileLock};
use pigeon_store::{
    database::Database,
    error::{KeyFileError, StoreError},
    key_files::{KeyFile, KeyFiles},
};

use super::{
    super::{Environment, ProfileError},
    clean_up::clean_up_under_lock,
    plan::{FirstRunChoice, FirstRunTier, first_run_tier},
};

mod failure;

pub(crate) use failure::CreationFailure;
use failure::{
    T1Failure, failure_of_the_crypto_call, failure_of_the_key_file_write, failure_of_the_record,
    failure_of_the_store, profile_error_of_a_write,
};

/// What a creation writes into its staging database with the root key it made:
/// the records the new profile holds from its first moment.
pub(crate) type StagingRecords<'a> = &'a dyn Fn(&Database, &RootKey) -> Result<(), StoreError>;

/// Makes the keys of a new profile at the tier of the selection and the choice
/// of `environment` (ADR 0008 section 2.3 rule 3), builds its staging database with
/// `records`, then writes its key file beside it. The caller refused a database
/// file, built `password` for a new wrap and removed the staging files of an
/// earlier attempt first, and promotes the staging database after.
///
/// # Errors
///
/// [`ProfileError::Protection`] with a temporary factor error for a hardware
/// answer and, without the choice, for a store that cannot answer;
/// [`ProfileError::KeyStoreSetUp`] for a refusal before a write, without the
/// choice; [`ProfileError::AlreadyExists`] when another creator wrote its key
/// file first; otherwise the errors of the crypto calls and of the store. Each
/// comes in the [`CreationFailure`] of what it leaves.
pub(crate) fn write_new_key_files(
    files: &KeyFiles<'_>,
    lock: &mut ProfileLock,
    keys: (&Password, &Seed),
    records: StagingRecords<'_>,
    environment: &Environment,
) -> Result<(RootKey, DatabaseKey), CreationFailure> {
    let choice = environment.first_run_choice();
    let tier = first_run_tier(environment, choice).map_err(CreationFailure::BeforeTheKeyFile)?;
    match tier {
        FirstRunTier::PasswordOnly => write_t2(files, lock, keys, records, environment),
        FirstRunTier::OsKeychain => match write_t1(files, lock, keys, records, environment) {
            Ok(made) => Ok(made),
            Err(T1Failure::Refused(_))
                if choice == FirstRunChoice::PasswordOnlyIfStoreCannotAnswer =>
            {
                // No key file was written: the staging database of the T1 keys goes.
                files
                    .remove_staging(lock)
                    .map_err(|error| CreationFailure::BeforeTheKeyFile(error.into()))?;
                write_t2(files, lock, keys, records, environment)
            }
            Err(T1Failure::Refused(error) | T1Failure::Failed(error)) => {
                Err(CreationFailure::BeforeTheKeyFile(error))
            }
            Err(T1Failure::KeyFileFailed(error)) => Err(CreationFailure::KeyFileBegun(error)),
        },
    }
}

/// The staging database `created` gave, filled with `records` and closed: what a
/// creation writes before its key file. Its errors leave no key file.
fn build_staging(
    created: Result<Database, StoreError>,
    records: impl FnOnce(&Database) -> Result<(), StoreError>,
) -> Result<(), StoreError> {
    let database = created?;
    records(&database)
}

/// The root key of a new device's draft and its password-only wrap (ADR 0025
/// section 2.8.5): the draft holds no item of the credential store, so a link
/// on T1 re-wraps this root key at its activation ([`begin_linked_t1`]).
///
/// # Errors
///
/// As `create_password_only_with_seed`.
pub(crate) fn draft_root_key(
    password: &Password,
    seed: &Seed,
    environment: &Environment,
) -> Result<(RootKey, WrappedRootKey), LocalProtectionError> {
    #[expect(
        clippy::disallowed_methods,
        reason = "the root key of a draft, password only until its activation re-wraps it (card PS-959, holder SL-HOLD-PS959-r3 A5)"
    )]
    let made = environment.with(|unlock_environment| {
        create_password_only_with_seed(password, seed, environment.wall_clock(), unlock_environment)
    })?;
    Ok(made)
}

/// A T2 key file: the password-only wrap of a new root key and its database
/// key, created exclusively beside the staging database `records` fills.
fn write_t2(
    files: &KeyFiles<'_>,
    lock: &mut ProfileLock,
    (password, seed): (&Password, &Seed),
    records: StagingRecords<'_>,
    environment: &Environment,
) -> Result<(RootKey, DatabaseKey), CreationFailure> {
    let before = |error: ProfileError| CreationFailure::BeforeTheKeyFile(error);
    #[expect(
        clippy::disallowed_methods,
        reason = "the T2 branch of the set-up, after the selection or the explicit choice gave tier T2 (card PS-959, ADR 0008 section 2.3 rule 3)"
    )]
    let made = draft_root_key(password, seed, environment);
    let (root_key, wrapped_root_key) = made.map_err(|error| before(error.into()))?;
    let (database_key, wrapped_database_key) =
        create_database_key(&root_key).map_err(|error| before(error.into()))?;
    let key_file = KeyFile {
        root_key: wrapped_root_key,
        database_key: wrapped_database_key,
    };
    build_staging(
        files.create_staging_database(lock, &database_key),
        |database| records(database, &root_key),
    )
    .map_err(|error| before(error.into()))?;
    match files.create(lock, &key_file, None) {
        Ok(()) => Ok((root_key, database_key)),
        // Of two callers that both saw no profile, the one that loses gets
        // `AlreadyExists` and writes nothing.
        Err(error @ StoreError::KeyFile(KeyFileError::AlreadyExists)) => {
            Err(before(profile_error_of_a_write(error)))
        }
        Err(error) => Err(CreationFailure::KeyFileBegun(error.into())),
    }
}

/// The T1 chain of a new profile (holder A4, steps 4 to 9), under one borrow of
/// `lock` from the record to the key file, with the staging database built
/// between the wrap and the key file.
fn write_t1(
    files: &KeyFiles<'_>,
    lock: &mut ProfileLock,
    (password, seed): (&Password, &Seed),
    records: StagingRecords<'_>,
    environment: &Environment,
) -> Result<(RootKey, DatabaseKey), T1Failure> {
    // P2: the entries an earlier attempt at this path left, before the record
    // takes a slot of the list. There is no key file on this branch.
    clean_up_under_lock(files, lock, environment);
    let attempt = record_an_attempt(files, lock, environment)?;
    let store = environment.os_keychain();
    #[expect(
        clippy::disallowed_methods,
        reason = "the one product T1 set-up of a new root key, after the durable record (card PS-959, holder SL-HOLD-PS959-r3 A4)"
    )]
    let created = environment.with(|unlock_environment| {
        create_with_os_keychain(
            password,
            store,
            attempt,
            seed,
            environment.wall_clock(),
            unlock_environment,
        )
    });
    let (root_key, wrapped_root_key, attempt) = created.map_err(failure_of_the_crypto_call)?;
    let (database_key, wrapped_database_key) = create_database_key(&root_key)
        .map_err(|error| T1Failure::Failed(ProfileError::from(error)))?;
    let mut staged = LinkedT1 {
        key_file: KeyFile {
            root_key: wrapped_root_key,
            database_key: wrapped_database_key,
        },
        attempt,
    };
    build_staging(
        staged.create_staging_database(files, &database_key),
        |database| records(database, &root_key),
    )
    .map_err(|error| T1Failure::Failed(error.into()))?;
    write_t1_key_file(files, staged.attempt, &staged.key_file)?;
    Ok((root_key, database_key))
}

/// Steps 5 and 6 of holder A4: the store prepares a name, and the store of
/// this crate records it under `lock`, which the attempt then holds.
fn record_an_attempt<'lock>(
    files: &KeyFiles<'_>,
    lock: &'lock mut ProfileLock,
    environment: &Environment,
) -> Result<RecordedAttempt<'lock>, T1Failure> {
    #[expect(
        clippy::disallowed_methods,
        reason = "the one product request of a T1 item name, before its record (card PS-959, holder SL-HOLD-PS959-r3 A4)"
    )]
    let prepared = environment.os_keychain().prepare_locator();
    let prepared = prepared.map_err(failure_of_the_store)?;
    #[expect(
        clippy::disallowed_methods,
        reason = "the one product record of a T1 attempt, under the profile lock (card PS-959, holder SL-HOLD-PS959-r3 A4)"
    )]
    let recorded = files.record_attempt(lock, prepared);
    recorded.map_err(failure_of_the_record)
}

/// Step 9 of holder A4: the T1 locator and the key file from `attempt`.
fn write_t1_key_file(
    files: &KeyFiles<'_>,
    attempt: RecordedAttempt<'_>,
    key_file: &KeyFile,
) -> Result<(), T1Failure> {
    #[expect(
        clippy::disallowed_methods,
        reason = "the one product write of a T1 key file, from its recorded attempt (card PS-959, holder SL-HOLD-PS959-r3 A4 and A5)"
    )]
    let written = files.create_t1(attempt, key_file);
    written.map_err(failure_of_the_key_file_write)
}

/// The draft of a new device, as its activation hands it to a T1 link: the
/// password-only wrap of its root key, its wrapped database key and its password
/// built for a new wrap (crit 9).
pub(crate) struct DraftKeys<'a> {
    /// The password-only wrap the draft made.
    pub(crate) root_key: &'a WrappedRootKey,
    /// The database key the draft sealed its records under, wrapped under the
    /// root key.
    pub(crate) database_key: &'a WrappedDatabaseKey,
    /// The password of the draft, built for a new wrap.
    pub(crate) password: &'a Password,
}

/// A T1 key file on its way, for a linked device and for a new
/// profile alike: the key file of the wrap and the attempt that holds the
/// profile lock until the key file is written, beside the staging database
/// built under that lock.
pub(crate) struct LinkedT1<'lock> {
    key_file: KeyFile,
    attempt: RecordedAttempt<'lock>,
}

/// What an activation writes: the T1 key file of a re-wrap, or the draft's own
/// password-only key file.
pub(crate) enum LinkedKeyFiles<'lock> {
    /// T1: build the staging database and write the key file through it.
    OsKeychain(LinkedT1<'lock>),
    /// T2: the draft's wraps, as they are.
    PasswordOnly,
}

/// The tier of an activation and, on T1, its set-up up to the re-wrap (holder
/// A5): the selection under `choice`, the prepared name, its record under
/// `lock`, then the T1 wrap of the draft's root key. The caller ran the clean-up
/// after its clearing (P3) and builds the staging database through the result.
///
/// # Errors
///
/// As [`write_new_key_files`] for the selection and the refusals; the errors of
/// the re-wrap (a draft whose password or database key does not open is
/// refused before the store is asked).
pub(crate) fn begin_linked_t1<'lock>(
    files: &KeyFiles<'_>,
    lock: &'lock mut ProfileLock,
    draft: &DraftKeys<'_>,
    environment: &Environment,
    choice: FirstRunChoice,
) -> Result<LinkedKeyFiles<'lock>, ProfileError> {
    match first_run_tier(environment, choice)? {
        FirstRunTier::PasswordOnly => Ok(LinkedKeyFiles::PasswordOnly),
        FirstRunTier::OsKeychain => match rewrap_the_draft(files, lock, draft, environment) {
            Ok(linked) => Ok(LinkedKeyFiles::OsKeychain(linked)),
            Err(T1Failure::Refused(_))
                if choice == FirstRunChoice::PasswordOnlyIfStoreCannotAnswer =>
            {
                Ok(LinkedKeyFiles::PasswordOnly)
            }
            Err(
                T1Failure::Refused(error)
                | T1Failure::Failed(error)
                | T1Failure::KeyFileFailed(error),
            ) => Err(error),
        },
    }
}

/// The record and the T1 re-wrap of the draft's root key (card PS-973): the key
/// file is built from the wrap and the database key of the token only, and the
/// draft's password-only wrap is never written on T1.
fn rewrap_the_draft<'lock>(
    files: &KeyFiles<'_>,
    lock: &'lock mut ProfileLock,
    draft: &DraftKeys<'_>,
    environment: &Environment,
) -> Result<LinkedT1<'lock>, T1Failure> {
    let attempt = record_an_attempt(files, lock, environment)?;
    let store = environment.os_keychain();
    #[expect(
        clippy::disallowed_methods,
        reason = "the one product T1 re-wrap, of a draft's root key at its activation (card PS-959, holder SL-HOLD-PS959-r3 A5; card PS-973)"
    )]
    let rewrapped = environment.with(|unlock_environment| {
        rewrap_onto_os_keychain(
            draft.root_key,
            draft.database_key,
            draft.password,
            store,
            attempt,
            environment.wall_clock(),
            unlock_environment,
        )
    });
    let token = rewrapped.map_err(failure_of_the_crypto_call)?;
    let key_file = KeyFile {
        root_key: token.wrap().clone(),
        database_key: token.database_key().clone(),
    };
    #[expect(
        clippy::disallowed_methods,
        reason = "the attempt of a re-wrap, for the T1 key-file write of a new profile (card PS-959, crit 9)"
    )]
    let attempt = token.into_attempt();
    Ok(LinkedT1 { key_file, attempt })
}

impl LinkedT1<'_> {
    /// The staging database of the activation, created under the lock the
    /// attempt holds (holder SL-HOLD-PS967 7/6 item 1).
    ///
    /// # Errors
    ///
    /// As `KeyFiles::create_staging_database_for_attempt`.
    pub(crate) fn create_staging_database(
        &mut self,
        files: &KeyFiles<'_>,
        key: &DatabaseKey,
    ) -> Result<Database, StoreError> {
        #[expect(
            clippy::disallowed_methods,
            reason = "the staging database of a T1 activation, under the lock its attempt holds (card PS-959, holder SL-HOLD-PS959-r3 A5)"
        )]
        let created = files.create_staging_database_for_attempt(&mut self.attempt, key);
        created
    }

    /// The T1 locator and the key file of the activation; the borrow of the
    /// lock ends here.
    ///
    /// # Errors
    ///
    /// As `KeyFiles::create_t1`, with [`KeyFileError::AlreadyExists`] when another
    /// creator wrote its key file first.
    pub(crate) fn write_key_files(self, files: &KeyFiles<'_>) -> Result<(), StoreError> {
        #[expect(
            clippy::disallowed_methods,
            reason = "the one product write of a linked T1 key file, from its recorded attempt (card PS-959, holder SL-HOLD-PS959-r3 A5)"
        )]
        let written = files.create_t1(self.attempt, &self.key_file);
        written
    }
}
