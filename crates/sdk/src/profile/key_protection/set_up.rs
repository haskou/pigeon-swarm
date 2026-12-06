// SPDX-License-Identifier: AGPL-3.0-only
//! The key files of a new profile, and of a linked device at its activation
//! (ADR 0008 section 2.10, steps 1 to 5).
//!
//! The T1 chain runs under one borrow of the profile lock: the store prepares
//! the item name, the attempt list records it durably, the crypto call stores
//! the value and wraps the root key, the staging database is built, and the
//! key-file write consumes the attempt. The SDK builds no name and no locator:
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

use super::{
    super::{Environment, ProfileError},
    clean_up::clean_up_under_lock,
    plan::{FirstRunChoice, FirstRunTier, first_run_tier},
    staged::{KeyFileTier, NewKeys, create_staged},
};

mod failure;

use failure::{
    T1Failure, failure_of_the_crypto_call, failure_of_the_record, failure_of_the_store,
    tier_failure,
};

/// What a creation writes into its staging database with the root key it made:
/// the records the new profile holds from its first moment.
pub(in crate::profile) type StagingRecords<'a> =
    &'a dyn Fn(&Database, &RootKey) -> Result<(), StoreError>;

/// Makes the keys of a new profile at the tier of the selection and the choice
/// of `environment` (ADR 0008 section 2.3 rule 3), builds its staging database,
/// writes its key file and promotes it through [`create_staged`]; the caller
/// refused a database file and cleared an earlier attempt. Errors:
/// [`ProfileError::Protection`], `KeyStoreSetUp`, `AlreadyExists`.
pub(in crate::profile) fn write_new_key_files(
    files: &KeyFiles<'_>,
    lock: &mut ProfileLock,
    password: &Password,
    seed: &Seed,
    records: StagingRecords<'_>,
    environment: &Environment,
) -> Result<NewKeys, ProfileError> {
    let choice = environment.first_run_choice();
    match first_run_tier(environment, choice)? {
        FirstRunTier::PasswordOnly => {
            create_on_t2(files, lock, password, seed, records, environment)
        }
        FirstRunTier::OsKeychain => {
            match create_on_t1(files, lock, password, seed, records, environment) {
                Ok(made) => Ok(made),
                // Nothing but the attempt entry was written, and the staged
                // creation removed the staging database of the T1 keys.
                Err(T1Failure::Refused(_))
                    if choice == FirstRunChoice::PasswordOnlyIfStoreCannotAnswer =>
                {
                    create_on_t2(files, lock, password, seed, records, environment)
                }
                Err(T1Failure::Refused(error) | T1Failure::Failed(error)) => Err(error),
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
    environment: &Environment,
) -> Result<NewKeys, T1Failure> {
    create_staged(
        files,
        lock,
        environment,
        |lock| write_t1(files, lock, password, seed, environment),
        |database, made| records(database, &made.root_key),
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
    environment: &Environment,
) -> Result<NewKeys, ProfileError> {
    create_staged(
        files,
        lock,
        environment,
        |_| write_t2(password, seed, environment),
        |database, made| records(database, &made.root_key),
    )
    .map_err(|failure| match tier_failure(failure) {
        T1Failure::Refused(error) | T1Failure::Failed(error) => error,
    })
}

/// The root key of a new device's draft, its password-only wrap and the
/// protection of that wrap (ADR 0025 section 2.8.5): the draft holds no
/// credential-store item, so a link on T1 re-wraps it at activation
/// ([`begin_linked_t1`]).
pub(crate) fn draft_root_key(
    password: &Password,
    seed: &Seed,
    environment: &Environment,
) -> Result<(RootKey, WrappedRootKey, Protection), LocalProtectionError> {
    #[expect(
        clippy::disallowed_methods,
        reason = "the root key of a draft, password only until its activation re-wraps it"
    )]
    let made = environment.with(|unlock_environment| {
        create_password_only_with_seed(password, seed, environment.wall_clock(), unlock_environment)
    })?;
    Ok(made)
}

/// The keys of a T2 key file: the password-only wrap of a new root key and its
/// database key, for the key file the staged creation creates exclusively beside
/// the staging database.
fn write_t2(
    password: &Password,
    seed: &Seed,
    environment: &Environment,
) -> Result<(KeyFileTier<'static>, NewKeys), T1Failure> {
    let before = |error: ProfileError| T1Failure::Failed(error);
    #[expect(
        clippy::disallowed_methods,
        reason = "the T2 branch of the set-up, after the selection or the explicit choice gave tier T2 (ADR 0008 section 2.3 rule 3)"
    )]
    let made = draft_root_key(password, seed, environment);
    let (root_key, wrapped_root_key, protection) = made.map_err(|error| before(error.into()))?;
    let (database_key, wrapped_database_key) =
        create_database_key(&root_key).map_err(|error| before(error.into()))?;
    let key_file = KeyFile {
        root_key: wrapped_root_key,
        database_key: wrapped_database_key,
    };
    Ok((
        KeyFileTier::PasswordOnly(key_file),
        NewKeys {
            root_key,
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
    environment: &Environment,
) -> Result<(KeyFileTier<'lock>, NewKeys), T1Failure> {
    // P2: the entries an earlier attempt at this path left, before the record
    // takes a slot of the list. There is no key file on this branch.
    clean_up_under_lock(files, lock, environment);
    let attempt = record_an_attempt(files, lock, environment)?;
    let store = environment.os_keychain();
    #[expect(
        clippy::disallowed_methods,
        reason = "the one product T1 set-up of a new root key, after the durable record"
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
    let (root_key, wrapped_root_key, protection, attempt) =
        created.map_err(failure_of_the_crypto_call)?;
    let (database_key, wrapped_database_key) = create_database_key(&root_key)
        .map_err(|error| T1Failure::Failed(ProfileError::from(error)))?;
    let linked = LinkedT1 {
        key_file: KeyFile {
            root_key: wrapped_root_key,
            database_key: wrapped_database_key,
        },
        attempt,
    };
    Ok((
        KeyFileTier::OsKeychain(linked),
        NewKeys {
            root_key,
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
    environment: &Environment,
) -> Result<RecordedAttempt<'lock>, T1Failure> {
    #[expect(
        clippy::disallowed_methods,
        reason = "the one product request of a T1 item name, before its record"
    )]
    let prepared = environment.os_keychain().prepare_locator();
    let prepared = prepared.map_err(failure_of_the_store)?;
    #[expect(
        clippy::disallowed_methods,
        reason = "the one product record of a T1 attempt, under the profile lock"
    )]
    let recorded = files.record_attempt(lock, prepared);
    recorded.map_err(failure_of_the_record)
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

/// The tier of an activation and, on T1, its set-up up to the re-wrap (ADR 0008
/// section 2.10): selection, prepared name, record under `lock`, then the T1
/// wrap of the draft's root key; on T2 the draft's password-only wraps. The
/// caller ran the clean-up; the staged creation ([`create_staged`]) takes the
/// result. Errors as [`write_new_key_files`], and a draft that does not open.
pub(crate) fn begin_linked_t1<'lock>(
    files: &KeyFiles<'_>,
    lock: &'lock mut ProfileLock,
    draft: &DraftKeys<'_>,
    environment: &Environment,
) -> Result<KeyFileTier<'lock>, ProfileError> {
    let choice = environment.first_run_choice();
    let draft_wraps = || {
        KeyFileTier::PasswordOnly(KeyFile {
            root_key: draft.root_key.clone(),
            database_key: draft.database_key.clone(),
        })
    };
    match first_run_tier(environment, choice)? {
        FirstRunTier::PasswordOnly => Ok(draft_wraps()),
        FirstRunTier::OsKeychain => match rewrap_the_draft(files, lock, draft, environment) {
            Ok(linked) => Ok(KeyFileTier::OsKeychain(linked)),
            Err(T1Failure::Refused(_))
                if choice == FirstRunChoice::PasswordOnlyIfStoreCannotAnswer =>
            {
                Ok(draft_wraps())
            }
            Err(T1Failure::Refused(error) | T1Failure::Failed(error)) => Err(error),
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
    environment: &Environment,
) -> Result<LinkedT1<'lock>, T1Failure> {
    let attempt = record_an_attempt(files, lock, environment)?;
    let store = environment.os_keychain();
    #[expect(
        clippy::disallowed_methods,
        reason = "the one product T1 re-wrap, of a draft's root key at its activation"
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
        reason = "the attempt of a re-wrap, for the T1 key-file write of a new profile"
    )]
    let attempt = token.into_attempt();
    Ok(LinkedT1 { key_file, attempt })
}

impl LinkedT1<'_> {
    /// The staging database of a T1 creation or activation, created under the
    /// lock the attempt holds (ADR 0008 section 2.10). Errors as the store
    /// call.
    pub(super) fn create_staging_database(
        &mut self,
        files: &KeyFiles<'_>,
        key: &DatabaseKey,
    ) -> Result<Database, StoreError> {
        #[expect(
            clippy::disallowed_methods,
            reason = "the staging database of a T1 activation, under the lock its attempt holds"
        )]
        let created = files.create_staging_database_for_attempt(&mut self.attempt, key);
        created
    }

    /// The T1 locator and the key file of a T1 creation or activation; the
    /// borrow of the lock ends here. Errors as `KeyFiles::create_t1`.
    pub(super) fn write_key_files(self, files: &KeyFiles<'_>) -> Result<(), StoreError> {
        #[expect(
            clippy::disallowed_methods,
            reason = "the one product write of a linked T1 key file, from its recorded attempt"
        )]
        let written = files.create_t1(self.attempt, &self.key_file);
        written
    }
}
