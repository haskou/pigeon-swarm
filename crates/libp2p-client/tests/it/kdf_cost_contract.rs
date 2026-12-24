// SPDX-License-Identifier: AGPL-3.0-only
//! The Argon2id cost a profile is opened at is the cost of its whole life, and
//! the default entries of a profile never leave the product cost (ADR 0002
//! section 2.3, amendment 2026-11-10, rules K1 to K5).
//!
//! One body, [`contract`], runs under both policies: [`production`] passes an
//! environment at the production cost, [`test_cost`] one at the test cost of
//! `ProfileEnvironment::test_cost`. Only the cost differs between the two (no
//! raise in either: the memory reading is unknown), so the same assertions
//! prove the test cost behaves as the product cost does for every step a
//! profile takes with its key file: create, reopen, a wrong password refused, a
//! password change, the protection read and the removal. Everything is real:
//! Argon2id, the `SQLCipher` file, the key file on disk.
//!
//! The canaries of [`production`] pin the product side: a profile made by any
//! default entry carries the floor tuple of ADR 0002 section 2.3 in its stored
//! header, and a key file written at the test cost is refused by every default
//! entry before any key is derived. The default entry of a recovery
//! (`begin_recovery`, whose candidate carries its environment to every step) is
//! one of them, on a real `pigeon-node` that holds test account A; `test_cost`
//! proves the carry of `begin_recovery_in`. `production` derives at the product cost,
//! so it is in the `argon2-heavy` group of `.config/nextest.toml`; `test_cost`
//! derives at the test cost and runs outside it.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup is a
// test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::support::ids::{lower_network_of, sdk_device};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use pigeon_core::account::Account;
use pigeon_crypto::{
    device::DeviceId,
    error::LocalProtectionError,
    identity_records::{RecordSigner, device_list::DeviceSet},
    mothers::{self, doubles::UnknownMemory},
    registration_id::RegistrationId,
};
use pigeon_platform::{clock::SystemClock, monotonic::ManualMonotonicClock};
use pigeon_sdk::RecordKind;
use pigeon_sdk::{
    NetworkId, PasswordChanged, Profile, ProfileError, RecoveryError, UnlockBudget,
    directory::DirectoryClient,
    new_device_draft::ProfileEnvironment,
    port::DirectoryConnector,
    profile::{FirstRunChoice, ProtectionLevel},
    recovery::{GateResult, RecoveryCandidate, begin_recovery, begin_recovery_in},
};
use pigeon_store::error::{KeyFileError, PrekeyError, StoreError};
use pigeon_test_support::login_keychain;

use crate::support::{self, node_process::NodeProcess};

const PASSWORD: &[u8] = b"kdf cost contract password";
const NEW_PASSWORD: &[u8] = b"kdf cost contract new password";
const WRONG_PASSWORD: &[u8] = b"kdf cost contract wrong password";

/// The bytes of the key file that sit before the 30-byte KDF header: the key
/// file version (1), then the wrapped root key up to its KDF header (version,
/// mode, kind, flags: 4). The layout is in `local_protection/format.rs` of
/// `pigeon-crypto`.
const HEADER_OFFSET: usize = 1 + 4;
/// The KDF header: `alg`, `version`, then `m`, `t` and `p` as little-endian
/// `u32` (ADR 0002 section 2.3).
const HEADER_FIELDS_LEN: usize = 2 + 3 * 4;
/// The mode byte of a password-only wrap, at offset 2 of the key file: every
/// profile of this binary is T2 (password only, no key store).
const MODE_PASSWORD_ONLY: u8 = 0x03;

/// `alg`, `version`, `m` in KiB, `t` and `p` of a stored header.
#[derive(Debug, PartialEq, Eq)]
struct StoredTuple {
    algorithm: u8,
    argon2_version: u8,
    memory_kib: u32,
    passes: u32,
    lanes: u32,
}

/// The floor tuple of ADR 0002 section 2.3: Argon2id (`alg` 1) version 0x13,
/// `m` = 262144 KiB (256 MiB), `t` = 3, `p` = 4.
const FLOOR: StoredTuple = StoredTuple {
    algorithm: 1,
    argon2_version: 0x13,
    memory_kib: 262_144,
    passes: 3,
    lanes: 4,
};

/// The test tuple of the same section, amendment 2026-11-10 with the `m` of
/// the amendment 2026-11-20: `m` = 16384 KiB (16 MiB), `t` = 1, `p` = 4.
const TEST_TUPLE: StoredTuple = StoredTuple {
    algorithm: 1,
    argon2_version: 0x13,
    memory_kib: 16_384,
    passes: 1,
    lanes: 4,
};

/// An environment that never raises and has no key store, at the cost that
/// `with_ports` gives, which is the production one in this build: `test_cost`
/// lowers it.
fn quiet_environment() -> ProfileEnvironment {
    ProfileEnvironment::with_ports(
        Box::new(UnknownMemory),
        Box::new(ManualMonotonicClock::stopped()),
    )
    .without_key_store()
}

fn key_file_of(database: &Path) -> PathBuf {
    let mut name = database.as_os_str().to_owned();
    name.push(".rootkey");
    PathBuf::from(name)
}

/// The stored KDF tuple of the profile at `database`, read from its key file.
fn stored_tuple(database: &Path) -> StoredTuple {
    let bytes = std::fs::read(key_file_of(database)).unwrap();
    assert_eq!(bytes[2], MODE_PASSWORD_ONLY, "a password-only wrap");
    let header = &bytes[HEADER_OFFSET..HEADER_OFFSET + HEADER_FIELDS_LEN];
    let field = |index: usize| {
        let start = 2 + 4 * index;
        u32::from_le_bytes(header[start..start + 4].try_into().unwrap())
    };
    StoredTuple {
        algorithm: header[0],
        argon2_version: header[1],
        memory_kib: field(0),
        passes: field(1),
        lanes: field(2),
    }
}

fn is_wrong_password(result: &Result<Profile, ProfileError>) -> bool {
    matches!(
        result,
        Err(ProfileError::Protection(cause))
            if cause.to_string() == LocalProtectionError::WrongPasswordOrFactor.to_string()
    )
}

/// The life of a profile with its key file, in `environment` every time: the
/// same outcomes and the same error variants whatever the cost.
fn contract(environment: fn() -> ProfileEnvironment) {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    let seed = mothers::provisioning_a();

    let created = Profile::open_or_create_in(&database, PASSWORD, seed, &environment()).unwrap();
    assert_eq!(created.device_id(), sdk_device(DeviceId::new(1).unwrap()));
    drop(created);

    let reopened = Profile::open_existing_in(&database, PASSWORD, &environment()).unwrap();
    assert_eq!(reopened.device_id(), sdk_device(DeviceId::new(1).unwrap()));
    drop(reopened);

    let wrong = Profile::open_existing_in(&database, WRONG_PASSWORD, &environment());
    assert!(is_wrong_password(&wrong), "a wrong password is refused");

    let changing = Profile::open_existing_in(&database, PASSWORD, &environment()).unwrap();
    assert_eq!(
        changing.change_password(PASSWORD, NEW_PASSWORD).unwrap(),
        PasswordChanged::Changed
    );
    assert_eq!(changing.protection().level(), ProtectionLevel::PasswordOnly);
    drop(changing);
    let old = Profile::open_existing_in(&database, PASSWORD, &environment());
    assert!(
        is_wrong_password(&old),
        "the old password no longer opens it"
    );

    let changed = Profile::open_existing_in(&database, NEW_PASSWORD, &environment()).unwrap();
    let authorization = changed.authorize(NEW_PASSWORD).unwrap();
    changed.delete_this_device_profile(authorization).unwrap();
    assert!(!database.exists(), "the database is removed");
    assert!(!key_file_of(&database).exists(), "the key file is removed");
    assert!(matches!(
        Profile::open_existing_in(&database, NEW_PASSWORD, &environment()),
        Err(ProfileError::Store(cause))
            if cause.to_string() == StoreError::KeyFile(KeyFileError::NoProfile).to_string()
    ));
}

/// An entry of a profile in the default environment (`ProfileEnvironment::for_open`,
/// plus at most one option that is not the cost), at `path` with [`PASSWORD`]
/// and the seed of test account A.
type DefaultEntry = fn(&Path) -> Result<Profile, ProfileError>;

/// Every entry that creates a profile in the default environment, by name.
fn creating_default_entries() -> [(&'static str, DefaultEntry); 5] {
    [
        ("open_or_create", |path| {
            Profile::open_or_create(path, PASSWORD, mothers::provisioning_a())
        }),
        ("open_or_create_as_device_in", |path| {
            Profile::open_or_create_as_device_in(
                path,
                PASSWORD,
                mothers::provisioning_a(),
                sdk_device(DeviceId::new(1).unwrap()),
                &ProfileEnvironment::for_open(),
            )
        }),
        ("open_or_create_in with linking clocks", |path| {
            Profile::open_or_create_in(
                path,
                PASSWORD,
                mothers::provisioning_a(),
                &ProfileEnvironment::for_open().with_linking_clocks(
                    Arc::new(SystemClock),
                    Arc::new(ManualMonotonicClock::stopped()),
                ),
            )
        }),
        ("open_or_create_in with a budget", |path| {
            Profile::open_or_create_in(
                path,
                PASSWORD,
                mothers::provisioning_a(),
                &ProfileEnvironment::for_open().with_unlock_budget(UnlockBudget::DEFAULT),
            )
        }),
        ("open_or_create_in with a first-run choice", |path| {
            Profile::open_or_create_in(
                path,
                PASSWORD,
                mothers::provisioning_a(),
                &ProfileEnvironment::for_open()
                    .with_first_run_choice(FirstRunChoice::FollowSelection),
            )
        }),
    ]
}

/// The text of the cause of a key file the store cannot read.
fn malformed_key_file() -> String {
    StoreError::KeyFile(KeyFileError::KeyFileMalformed).to_string()
}

fn is_malformed_key_file<T>(result: &Result<T, ProfileError>) -> bool {
    matches!(
        result,
        Err(ProfileError::Store(cause)) if cause.to_string() == malformed_key_file()
    )
}

/// The network the node of the recovery canaries serves, and its hexadecimal
/// for the node's `--served-network` flag.
const NETWORK: &[u8] = b"public";
/// One-time prekeys a recovery of these tests publishes.
const RECOVERY_PREKEYS: usize = 1;

/// The seed of test account A as a recovery takes it: its 64 canonical
/// characters.
fn typed_seed_a() -> &'static str {
    std::str::from_utf8(mothers::provisioning_a()).unwrap()
}

/// A real node that holds the `IdentityDoc` and a `DeviceList` v1 of test
/// account A, which lists a first device (id 1) under a fresh key: what a
/// recovery of that account finds. The records are signed with the account's
/// keys, as any holder of the seed can.
fn node_with_account_a(runtime: &tokio::runtime::Runtime) -> (NodeProcess, String) {
    let (node, address) = NodeProcess::identities();
    let account =
        Account::from_seed_bytes(mothers::provisioning_a(), RegistrationId::generate()).unwrap();
    let identity = account.identity().unwrap();
    let identity_pq = account.identity_pq().unwrap();
    let doc = RecordSigner::new(&identity, &identity_pq)
        .unwrap()
        .identity_doc(
            1,
            vec![lower_network_of(&NetworkId::new(NETWORK.to_vec()).unwrap())],
            None,
        )
        .unwrap();
    let first_key = pigeon_crypto::mothers::device_auth_public_key();
    let mut devices = DeviceSet::new();
    devices.add(DeviceId::new(1).unwrap(), first_key).unwrap();
    let list = support::signed_device_list(&account, 1, &devices);
    runtime.block_on(async {
        let sender = support::TestSender::new();
        let mut directory = DirectoryClient::new(
            crate::support::connector()
                .connect_directory(&address)
                .await
                .unwrap(),
        );
        directory
            .publish_record(RecordKind::IdentityDoc, doc, sender.permit())
            .await
            .unwrap();
        directory
            .publish_record(RecordKind::DeviceList, list, sender.permit())
            .await
            .unwrap();
    });
    (node, address)
}

/// The candidate of test account A at `address`, from the default entry.
fn default_candidate(runtime: &tokio::runtime::Runtime, address: &str) -> RecoveryCandidate {
    runtime
        .block_on(begin_recovery(
            &crate::support::connector(),
            address,
            typed_seed_a(),
        ))
        .unwrap()
}

/// Activates `candidate` at `database` and drops the recovered identity.
fn activate_at(
    runtime: &tokio::runtime::Runtime,
    candidate: RecoveryCandidate,
    database: &Path,
) -> Result<(), RecoveryError> {
    runtime
        .block_on(candidate.activate(
            &crate::support::connector(),
            database,
            PASSWORD,
            RECOVERY_PREKEYS,
            &SystemClock,
        ))
        .map(drop)
}

fn is_malformed_key_file_of_a_recovery<T>(result: &Result<T, RecoveryError>) -> bool {
    matches!(
        result,
        Err(RecoveryError::Profile(ProfileError::Store(cause)))
            if cause.to_string() == malformed_key_file()
    )
}

/// The contract at the product cost, and the canaries of the default entries.
mod production {
    use super::*;

    fn environment() -> ProfileEnvironment {
        quiet_environment()
    }

    #[test]
    fn the_life_of_a_profile_keeps_its_outcomes_at_the_product_cost() {
        contract(environment);
    }

    /// An environment over given ports starts at the production cost: a profile
    /// made in `quiet_environment()` carries the floor tuple, so the contract
    /// above runs at the product cost and `test_cost` is the only way down.
    #[test]
    fn an_environment_over_given_ports_writes_the_floor_header() {
        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("ports.db");

        drop(
            Profile::open_or_create_in(
                &database,
                PASSWORD,
                mothers::provisioning_a(),
                &quiet_environment(),
            )
            .unwrap(),
        );

        assert_eq!(stored_tuple(&database), FLOOR);
    }

    /// Each default entry that creates a profile writes the floor tuple: none of
    /// them reaches the test cost, whatever a test build compiles in.
    #[test]
    fn the_default_entries_write_the_floor_header() {
        if login_keychain::is_the_key_store_of(std::env::consts::OS) {
            eprintln!("{}", login_keychain::NOT_RUN);
            return;
        }
        for (entry, create) in creating_default_entries() {
            let directory = tempfile::tempdir().unwrap();
            let database = directory.path().join("profile.db");

            drop(create(&database).unwrap_or_else(|error| panic!("{entry}: {error}")));

            assert_eq!(
                stored_tuple(&database),
                FLOOR,
                "{entry} writes the floor tuple"
            );
        }
    }

    /// The default entry of a recovery writes the floor tuple too: the profile
    /// its activation makes, on a real node. A test of its own, apart from the
    /// entries above, because it starts a node.
    #[test]
    fn the_default_recovery_entry_writes_the_floor_header() {
        if login_keychain::is_the_key_store_of(std::env::consts::OS) {
            eprintln!("{}", login_keychain::NOT_RUN);
            return;
        }
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let (_node, address) = node_with_account_a(&runtime);
        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("recovered.db");
        activate_at(&runtime, default_candidate(&runtime, &address), &database)
            .unwrap_or_else(|error| panic!("begin_recovery: {error}"));
        assert_eq!(
            stored_tuple(&database),
            FLOOR,
            "begin_recovery writes the floor tuple"
        );
    }

    /// A key file written at the test cost is refused by every default entry
    /// as a malformed key file: the header is read before any key is derived,
    /// so the refusal comes with the right password too, no profile handle
    /// comes back and the key file is left as it was.
    #[test]
    fn a_test_cost_profile_is_refused_by_the_default_entries() {
        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("test-cost.db");
        drop(
            Profile::open_or_create_in(
                &database,
                PASSWORD,
                mothers::provisioning_a(),
                &quiet_environment().test_cost(),
            )
            .unwrap(),
        );
        assert_eq!(stored_tuple(&database), TEST_TUPLE);
        let written = std::fs::read(key_file_of(&database)).unwrap();

        assert!(
            is_malformed_key_file(&Profile::open_existing_in(
                &database,
                PASSWORD,
                &ProfileEnvironment::for_open()
            )),
            "open refuses a test-cost key file before any derivation"
        );
        for (entry, open) in creating_default_entries() {
            assert!(
                is_malformed_key_file(&open(&database)),
                "{entry} refuses a test-cost key file before any derivation"
            );
        }
        assert!(
            is_malformed_key_file(&Profile::check_new_in(
                &database,
                PASSWORD,
                &ProfileEnvironment::for_open()
            )),
            "check_new_in refuses a test-cost key file"
        );
        assert!(
            is_malformed_key_file(&Profile::check_new_in(
                &database,
                PASSWORD,
                &ProfileEnvironment::for_open()
                    .with_first_run_choice(FirstRunChoice::FollowSelection)
            )),
            "check_new_in with a first-run choice refuses a test-cost key file"
        );
        assert_eq!(
            std::fs::read(key_file_of(&database)).unwrap(),
            written,
            "the key file is left as it was"
        );
    }

    /// A recovery begun by the default entry refuses a profile of its account
    /// written at the test cost in every step that opens or creates one (the
    /// stuck exit's preview, the resume, the finishing, the giving up and the
    /// activation): the header is read before any key is derived, and the key
    /// file is left as it was.
    #[test]
    fn a_test_cost_profile_is_refused_by_the_default_recovery_entry() {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let (_node, address) = node_with_account_a(&runtime);
        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("recovered.db");
        drop(
            Profile::open_or_create_as_device_in(
                &database,
                PASSWORD,
                mothers::provisioning_a(),
                sdk_device(DeviceId::new(2).unwrap()),
                &quiet_environment().test_cost(),
            )
            .unwrap(),
        );
        let written = std::fs::read(key_file_of(&database)).unwrap();

        let candidate = default_candidate(&runtime, &address);
        assert!(
            is_malformed_key_file_of_a_recovery(
                &candidate.preview_stuck_publication(&database, PASSWORD)
            ),
            "preview_stuck_publication refuses a test-cost key file"
        );
        assert!(
            is_malformed_key_file_of_a_recovery(&runtime.block_on(candidate.resume(
                &crate::support::connector(),
                &database,
                PASSWORD,
                RECOVERY_PREKEYS,
                &SystemClock,
            ))),
            "resume refuses a test-cost key file"
        );
        assert!(
            is_malformed_key_file_of_a_recovery(&runtime.block_on(
                default_candidate(&runtime, &address).finish(
                    &crate::support::connector(),
                    &database,
                    PASSWORD,
                    GateResult::PasswordVerified,
                    RECOVERY_PREKEYS,
                    &SystemClock,
                )
            )),
            "finish refuses a test-cost key file"
        );
        assert!(
            is_malformed_key_file_of_a_recovery(&runtime.block_on(
                default_candidate(&runtime, &address).give_up(
                    &crate::support::connector(),
                    &database,
                    PASSWORD,
                    GateResult::PasswordVerified,
                )
            )),
            "give_up refuses a test-cost key file"
        );
        assert!(
            is_malformed_key_file_of_a_recovery(&activate_at(
                &runtime,
                default_candidate(&runtime, &address),
                &database
            )),
            "activate refuses a test-cost key file"
        );
        assert_eq!(
            std::fs::read(key_file_of(&database)).unwrap(),
            written,
            "the key file is left as it was"
        );
    }
}

/// The contract at the test cost, which a `tests/` file selects through the
/// `test-support` method `ProfileEnvironment::test_cost` (ADR 0002 section 2.3,
/// amendment 2026-11-10).
mod test_cost {
    use super::*;

    fn environment() -> ProfileEnvironment {
        quiet_environment().test_cost()
    }

    #[test]
    fn the_life_of_a_profile_keeps_its_outcomes_at_the_test_cost() {
        contract(environment);
    }

    /// The profile keeps the cost it was made at: the new wrap of a password
    /// change is written at the test tuple again.
    #[test]
    fn a_profile_keeps_the_test_cost_through_a_password_change() {
        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("profile.db");
        let profile = Profile::open_or_create_in(
            &database,
            PASSWORD,
            mothers::provisioning_b(),
            &environment(),
        )
        .unwrap();
        assert_eq!(stored_tuple(&database), TEST_TUPLE);

        assert_eq!(
            profile.change_password(PASSWORD, NEW_PASSWORD).unwrap(),
            PasswordChanged::Changed
        );
        drop(profile);

        assert_eq!(stored_tuple(&database), TEST_TUPLE);
    }

    /// Every `_in` entry reads a key file at the cost of its environment: each
    /// opens (or, for the check of a new profile, finds) the test-cost profile
    /// that the default entries refuse.
    #[test]
    fn every_in_entry_reads_the_key_file_at_the_cost_of_its_environment() {
        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("profile.db");
        let seed = mothers::provisioning_b();
        drop(Profile::open_or_create_in(&database, PASSWORD, seed, &environment()).unwrap());

        drop(Profile::open_existing_in(&database, PASSWORD, &environment()).unwrap());
        drop(Profile::open_or_create_in(&database, PASSWORD, seed, &environment()).unwrap());
        drop(
            Profile::open_or_create_as_device_in(
                &database,
                PASSWORD,
                seed,
                sdk_device(DeviceId::new(1).unwrap()),
                &environment(),
            )
            .unwrap(),
        );
        drop(
            Profile::open_or_create_in(
                &database,
                PASSWORD,
                seed,
                &environment().with_linking_clocks(
                    Arc::new(SystemClock),
                    Arc::new(ManualMonotonicClock::stopped()),
                ),
            )
            .unwrap(),
        );
        assert!(matches!(
            Profile::check_new_in(
                &database,
                PASSWORD,
                &environment().with_first_run_choice(FirstRunChoice::FollowSelection),
            ),
            Err(ProfileError::AlreadyExists)
        ));
        assert_eq!(stored_tuple(&database), TEST_TUPLE);
    }

    /// A recovery begun in an environment keeps it: the profile its
    /// activation makes is at the test tuple, and the resume of that profile
    /// in the same environment opens it (and finds the recovery complete).
    #[test]
    fn a_recovery_begun_at_the_test_cost_makes_its_profile_at_the_test_cost() {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let (_node, address) = node_with_account_a(&runtime);
        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("recovered.db");
        let begin = || {
            runtime
                .block_on(begin_recovery_in(
                    &crate::support::connector(),
                    &address,
                    typed_seed_a(),
                    environment(),
                ))
                .unwrap()
        };

        activate_at(&runtime, begin(), &database).unwrap();
        assert_eq!(stored_tuple(&database), TEST_TUPLE);

        let resumed = runtime.block_on(begin().resume(
            &crate::support::connector(),
            &database,
            PASSWORD,
            RECOVERY_PREKEYS,
            &SystemClock,
        ));
        assert!(
            matches!(
                resumed,
                Err(RecoveryError::Sdk(error))
                    if error == StoreError::Prekey(PrekeyError::PrivatePrekeysAlreadyHeld).into()
            ),
            "the resume opened the test-cost profile and refused a second publication"
        );
        assert_eq!(stored_tuple(&database), TEST_TUPLE);
    }
}
