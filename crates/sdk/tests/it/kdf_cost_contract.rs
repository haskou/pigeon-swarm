// SPDX-License-Identifier: AGPL-3.0-only
//! The Argon2id cost a profile is opened at is the cost of its whole life, and
//! the default entries of a profile never leave the product cost (ADR 0002
//! section 2.3, amendment 2026-11-10; holder SL-HOLD-DOUBLES, rules K1 to K5).
//!
//! One body, [`contract`], runs under both policies: [`production`] passes an
//! environment at `KdfCost::PRODUCTION`, [`test_cost`] one at the test cost of
//! `pigeon-crypto`. Only the cost differs between the two (no raise in either:
//! the memory reading is unknown), so the same assertions prove the test cost
//! behaves as the product cost does for every step a profile takes with its
//! key file: create, reopen, a wrong password refused, a password change, the
//! protection read and the removal. Everything is real: Argon2id, the
//! `SQLCipher` file, the key file on disk.
//!
//! The canaries of [`production`] pin the product side: a profile made by any
//! default entry carries the floor tuple of ADR 0002 section 2.3 in its stored
//! header, and a key file written at the test cost is refused by every default
//! entry before any key is derived. `production` derives at the product cost,
//! so it is in the `argon2-heavy` group of `.config/nextest.toml`; `test_cost`
//! derives at the test cost and runs outside it.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111): a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};
use std::sync::Arc;

use pigeon_crypto::{
    device::DeviceId,
    error::LocalProtectionError,
    kdf::cost::{KdfCost, test_cost::policy as test_cost_policy},
    mothers,
};
use pigeon_platform::{
    clock::SystemClock,
    memory::{MemInfo, MemoryProbe},
    monotonic::ManualMonotonicClock,
};
use pigeon_sdk::{
    Profile, ProfileError, UnlockBudget,
    new_device_draft::DraftEnvironment,
    profile::{FirstRunChoice, KeyProtection},
};
use pigeon_store::error::StoreError;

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
/// profile of this binary is T2 (`no_session_bus`).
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

/// The test tuple of the same section, amendment 2026-11-10: `m` = 65536 KiB
/// (64 MiB), `t` = 1, `p` = 4.
const TEST_TUPLE: StoredTuple = StoredTuple {
    algorithm: 1,
    argon2_version: 0x13,
    memory_kib: 65_536,
    passes: 1,
    lanes: 4,
};

/// Memory that is unknown: no unlock tries a raise, under either policy.
struct UnknownMemory;

impl MemoryProbe for UnknownMemory {
    fn read(&self) -> Option<MemInfo> {
        None
    }
}

/// An environment that never raises, at `cost`.
fn quiet_environment_at(cost: KdfCost) -> DraftEnvironment {
    DraftEnvironment::with_ports(
        Box::new(UnknownMemory),
        Box::new(ManualMonotonicClock::stopped()),
    )
    .with_kdf_cost(cost)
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
        Err(ProfileError::Protection(
            LocalProtectionError::WrongPasswordOrFactor
        ))
    )
}

/// The life of a profile with its key file, in `environment` every time: the
/// same outcomes and the same error variants whatever the cost.
fn contract(environment: fn() -> DraftEnvironment) {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    let seed = mothers::provisioning_a();

    let created = Profile::open_or_create_in(&database, PASSWORD, seed, &environment()).unwrap();
    assert_eq!(created.device_id(), DeviceId::new(1).unwrap());
    drop(created);

    let reopened = Profile::open_existing_in(&database, PASSWORD, &environment()).unwrap();
    assert_eq!(reopened.device_id(), DeviceId::new(1).unwrap());
    drop(reopened);

    let wrong = Profile::open_existing_in(&database, WRONG_PASSWORD, &environment());
    assert!(is_wrong_password(&wrong), "a wrong password is refused");

    let mut changing = Profile::open_existing_in(&database, PASSWORD, &environment()).unwrap();
    changing.change_password(PASSWORD, NEW_PASSWORD).unwrap();
    assert_eq!(
        changing.key_protection().unwrap(),
        KeyProtection::PasswordOnly
    );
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
        Err(ProfileError::Store(StoreError::NoProfile))
    ));
}

/// A default entry of a profile, which takes no environment, at `path` with
/// [`PASSWORD`] and the seed of test account A.
type DefaultEntry = fn(&Path) -> Result<Profile, ProfileError>;

/// Every default entry that creates a profile, by name.
fn creating_default_entries() -> [(&'static str, DefaultEntry); 5] {
    [
        ("open_or_create", |path| {
            Profile::open_or_create(path, PASSWORD, mothers::provisioning_a())
        }),
        ("open_or_create_as_device", |path| {
            Profile::open_or_create_as_device(
                path,
                PASSWORD,
                mothers::provisioning_a(),
                DeviceId::new(1).unwrap(),
            )
        }),
        ("open_or_create_on_clocks", |path| {
            Profile::open_or_create_on_clocks(
                path,
                PASSWORD,
                mothers::provisioning_a(),
                Arc::new(SystemClock),
                Arc::new(ManualMonotonicClock::stopped()),
            )
        }),
        ("open_or_create_with_budget", |path| {
            Profile::open_or_create_with_budget(
                path,
                PASSWORD,
                mothers::provisioning_a(),
                UnlockBudget::DEFAULT,
            )
        }),
        ("open_or_create_with_choice", |path| {
            Profile::open_or_create_with_choice(
                path,
                PASSWORD,
                mothers::provisioning_a(),
                FirstRunChoice::FollowSelection,
            )
        }),
    ]
}

fn is_malformed_key_file<T>(result: &Result<T, ProfileError>) -> bool {
    matches!(
        result,
        Err(ProfileError::Store(StoreError::KeyFileMalformed))
    )
}

/// The contract at the product cost, and the canaries of the default entries.
mod production {
    use super::*;

    fn environment() -> DraftEnvironment {
        quiet_environment_at(KdfCost::PRODUCTION)
    }

    #[test]
    fn the_life_of_a_profile_keeps_its_outcomes_at_the_product_cost() {
        contract(environment);
    }

    /// Each default entry that creates a profile writes the floor tuple: none of
    /// them reaches the test cost, whatever a test build compiles in.
    #[test]
    fn the_default_entries_write_the_floor_header() {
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
                &quiet_environment_at(test_cost_policy()),
            )
            .unwrap(),
        );
        assert_eq!(stored_tuple(&database), TEST_TUPLE);
        let written = std::fs::read(key_file_of(&database)).unwrap();

        assert!(
            is_malformed_key_file(&Profile::open(&database, PASSWORD)),
            "open refuses a test-cost key file before any derivation"
        );
        for (entry, open) in creating_default_entries() {
            assert!(
                is_malformed_key_file(&open(&database)),
                "{entry} refuses a test-cost key file before any derivation"
            );
        }
        assert!(
            is_malformed_key_file(&Profile::check_new(&database, PASSWORD)),
            "check_new refuses a test-cost key file"
        );
        assert!(
            is_malformed_key_file(&Profile::check_new_with_choice(
                &database,
                PASSWORD,
                FirstRunChoice::FollowSelection,
            )),
            "check_new_with_choice refuses a test-cost key file"
        );
        assert_eq!(
            std::fs::read(key_file_of(&database)).unwrap(),
            written,
            "the key file is left as it was"
        );
    }
}

/// The contract at the test cost, which a `tests/` file selects through the
/// gated `test_cost::policy` of `pigeon-crypto` (ADR 0002 section 2.3,
/// amendment 2026-11-10).
mod test_cost {
    use super::*;

    fn environment() -> DraftEnvironment {
        quiet_environment_at(test_cost_policy())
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
        let mut profile = Profile::open_or_create_in(
            &database,
            PASSWORD,
            mothers::provisioning_b(),
            &environment(),
        )
        .unwrap();
        assert_eq!(stored_tuple(&database), TEST_TUPLE);

        profile.change_password(PASSWORD, NEW_PASSWORD).unwrap();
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
                DeviceId::new(1).unwrap(),
                &environment(),
            )
            .unwrap(),
        );
        drop(
            Profile::open_or_create_on_clocks_in(
                &database,
                PASSWORD,
                seed,
                Arc::new(SystemClock),
                Arc::new(ManualMonotonicClock::stopped()),
                &environment(),
            )
            .unwrap(),
        );
        assert!(matches!(
            Profile::check_new_with_choice_in(
                &database,
                PASSWORD,
                FirstRunChoice::FollowSelection,
                &environment(),
            ),
            Err(ProfileError::AlreadyExists)
        ));
        assert_eq!(stored_tuple(&database), TEST_TUPLE);
    }
}
