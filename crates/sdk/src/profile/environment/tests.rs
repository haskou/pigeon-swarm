// SPDX-License-Identifier: AGPL-3.0-only
//! The unlock time budget of an [`Environment`] (holder SL-HOLD-PS1073, cases
//! K7 and K8; ADR 0002 section 2.5 step 3): the default every entry keeps, the
//! one builder that sets another, and the raise that the budget decides.

use std::time::Duration;

use pigeon_crypto::{kdf::UnlockBudget, seed::Seed};
use pigeon_platform::{
    memory::{MemInfo, MemoryProbe},
    monotonic::ManualMonotonicClock,
};
use pigeon_store::key_files::PlatformFiles;

use super::{DraftEnvironment, Environment, noted_budget};
use crate::{
    kdf_slots::exclusive_memory_lock, profile::Profile, profile::test_environment::UnknownMemory,
};

const PASSWORD: &str = "correct horse battery staple";
const SEED: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";

/// The budget an [`Environment`] hands to the unlock chain.
fn budget_of(environment: &Environment) -> UnlockBudget {
    environment.with(|unlock| unlock.budget)
}

fn budget_of_millis(millis: u64) -> UnlockBudget {
    UnlockBudget::new(Duration::from_millis(millis)).unwrap()
}

fn quiet_environment() -> Environment {
    Environment::with_ports(
        Box::new(UnknownMemory),
        Box::new(ManualMonotonicClock::stopped()),
    )
}

#[test]
fn every_constructor_keeps_the_default_unlock_budget() {
    assert_eq!(budget_of(&quiet_environment()), UnlockBudget::DEFAULT);
    assert_eq!(budget_of(&Environment::for_open()), UnlockBudget::DEFAULT);
    assert_eq!(budget_of(&Environment::system()), UnlockBudget::DEFAULT);
    assert_eq!(
        budget_of(&Environment::without_raise()),
        UnlockBudget::DEFAULT
    );
    let draft = DraftEnvironment::with_ports(
        Box::new(UnknownMemory),
        Box::new(ManualMonotonicClock::stopped()),
    );
    assert_eq!(budget_of(draft.environment()), UnlockBudget::DEFAULT);
    assert_eq!(
        budget_of(DraftEnvironment::system().environment()),
        UnlockBudget::DEFAULT
    );
}

#[test]
fn the_budget_that_the_builder_sets_reaches_the_unlock_environment() {
    for millis in [250, 1000, 1800, 3000] {
        let budget = budget_of_millis(millis);
        assert_eq!(
            budget_of(&quiet_environment().with_unlock_budget(budget)),
            budget
        );
    }
}

#[test]
fn the_open_environment_carries_the_budget_it_is_asked_for() {
    let max = budget_of_millis(3000);
    assert_eq!(budget_of(&Environment::for_open_with(max)), max);
    assert_eq!(noted_budget::take(), Some(max));
    assert_eq!(noted_budget::take(), None, "the note is read once");
}

/// `Profile::open_or_create` is `open_or_create_with_budget` at the default, and
/// the new entry passes the budget it was given, not a fixed one.
#[test]
fn open_or_create_asks_for_the_default_budget_and_the_new_entry_for_its_own() {
    let _lock = exclusive_memory_lock();
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("profile.db");
    noted_budget::take();

    drop(Profile::open_or_create(&path, PASSWORD.as_bytes(), SEED).unwrap());
    assert_eq!(noted_budget::take(), Some(UnlockBudget::DEFAULT));

    let max = budget_of_millis(3000);
    drop(Profile::open_or_create_with_budget(&path, PASSWORD.as_bytes(), SEED, max).unwrap());
    assert_eq!(noted_budget::take(), Some(max));

    let min = budget_of_millis(250);
    drop(Profile::open_or_create_with_budget(&path, PASSWORD.as_bytes(), SEED, min).unwrap());
    assert_eq!(noted_budget::take(), Some(min));
}

// ---- K8: the budget decides the raise -------------------------------------------

/// 2.5 GiB of RAM with plenty free: total / 8 is exactly 320 MiB, so the policy
/// allows one step (256 to 320 MiB) and the time budget is the only thing left
/// that decides.
struct RoomForOneStep;

impl MemoryProbe for RoomForOneStep {
    fn read(&self) -> Option<MemInfo> {
        const GIB: u64 = 1024 * 1024 * 1024;
        Some(MemInfo {
            available: 64 * GIB,
            total: GIB * 5 / 2,
        })
    }
}

/// The unlock reads the clock once before and once after the derivation, so a
/// clock that steps 900 ms per read measures a derivation of exactly 900 ms:
/// 900 ms scaled to 320 MiB is 1125 ms, over the default budget of 1000 ms and
/// under the largest of 3000 ms.
const MEASURED_DERIVATION: Duration = Duration::from_millis(900);

/// The first byte of `m` in a key file: the key file version (1), the wrapped
/// root key up to its KDF header (4), then `alg` and `version` of the header
/// (2); see `local_protection/format.rs` of `pigeon-crypto`.
const MEMORY_OFFSET: usize = 7;
const FLOOR_KIB: u32 = 256 * 1024;
const FIRST_STEP_KIB: u32 = 320 * 1024;

/// The Argon2id memory cost, in KiB, that a key file stores in its KDF header.
fn stored_memory_kib(key_file: &[u8]) -> u32 {
    u32::from_le_bytes(
        key_file[MEMORY_OFFSET..MEMORY_OFFSET + 4]
            .try_into()
            .unwrap(),
    )
}

fn key_file_after_an_open_at(budget: UnlockBudget) -> (Vec<u8>, Vec<u8>) {
    let _lock = exclusive_memory_lock();
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("profile.db");
    let key_file = directory.path().join("profile.db.rootkey");
    let seed = Seed::from_provisioning(SEED).unwrap();
    drop(
        Profile::open_in(
            &path,
            PASSWORD.as_bytes(),
            &seed,
            &PlatformFiles,
            &quiet_environment(),
        )
        .unwrap(),
    );
    let before = std::fs::read(&key_file).unwrap();
    let environment = Environment::with_ports(
        Box::new(RoomForOneStep),
        Box::new(ManualMonotonicClock::stepping(MEASURED_DERIVATION)),
    )
    .with_unlock_budget(budget);
    drop(
        Profile::open_in(
            &path,
            PASSWORD.as_bytes(),
            &seed,
            &PlatformFiles,
            &environment,
        )
        .unwrap(),
    );
    (before, std::fs::read(&key_file).unwrap())
}

#[test]
fn a_derivation_over_four_fifths_of_the_default_budget_is_not_raised() {
    let (before, after) = key_file_after_an_open_at(UnlockBudget::DEFAULT);
    assert_eq!(before, after, "the default budget raised a slow derivation");
}

#[test]
fn the_largest_budget_raises_the_same_derivation() {
    let (before, after) = key_file_after_an_open_at(budget_of_millis(3000));
    assert_ne!(before, after, "the largest budget did not raise it");
    assert_eq!(
        stored_memory_kib(&before),
        FLOOR_KIB,
        "a new profile is at the floor"
    );
    assert_eq!(
        stored_memory_kib(&after),
        FIRST_STEP_KIB,
        "the one step the machine allows is 256 to 320 MiB"
    );
}
