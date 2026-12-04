// SPDX-License-Identifier: AGPL-3.0-only
//! The unlock time budget of an [`Environment`] (cases
//! K7 and K8; ADR 0002 section 2.5 step 3): the default every entry keeps, the
//! one builder that sets another, and the raise that the budget decides. Also
//! the one raise attempt of the process (ADR 0002 section 2.5 step 1, cases
//! P2 to P4): every environment of a thread shares it.

use super::unlock_budget::UnlockBudget as SdkUnlockBudget;
use std::{sync::Arc, time::Duration};

use pigeon_crypto::kdf::UnlockBudget;
use pigeon_platform::{
    clock::SystemClock,
    memory::{MemInfo, MemoryProbe},
    monotonic::ManualMonotonicClock,
};
use pigeon_store::key_files::PlatformFiles;

use super::{Environment, ProfileEnvironment};
use crate::{
    profile::Profile,
    profile::{FirstRunChoice, test_environment::UnknownMemory},
};

use crate::test_seed::PASSWORD;
const SEED: &[u8] = pigeon_crypto::mothers::provisioning_a();

/// The budget an [`Environment`] hands to the unlock chain.
fn budget_of(environment: &Environment) -> UnlockBudget {
    environment.with(|unlock| unlock.budget)
}

fn budget_of_millis(millis: u64) -> UnlockBudget {
    UnlockBudget::new(Duration::from_millis(millis)).unwrap()
}

/// The environment of the opens that make a profile before a raise: no memory
/// reading, so no raise, at the production cost. Every test of this module that
/// reads or writes a stored memory cost runs at the production cost (the raise
/// ladder and the floor of ADR 0002 section 2.5); the test cost never raises, so
/// it could not show them.
fn quiet_environment() -> Environment {
    Environment::with_ports(
        Box::new(UnknownMemory),
        Box::new(ManualMonotonicClock::stopped()),
    )
    .with_production_cost()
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
    let draft = ProfileEnvironment::with_ports(
        Box::new(UnknownMemory),
        Box::new(ManualMonotonicClock::stopped()),
    );
    assert_eq!(budget_of(draft.environment()), UnlockBudget::DEFAULT);
    assert_eq!(
        budget_of(ProfileEnvironment::system().environment()),
        UnlockBudget::DEFAULT
    );
}

/// The public environment of the default entries keeps every default (budget,
/// first-run choice), and its cost setter changes the cost and nothing else
/// (case K2).
#[test]
fn the_public_open_environment_keeps_the_defaults_and_its_cost_setter_only_the_cost() {
    let open = ProfileEnvironment::for_open();
    assert_eq!(budget_of(open.environment()), UnlockBudget::DEFAULT);
    assert_eq!(
        open.environment().first_run_choice(),
        FirstRunChoice::FollowSelection
    );

    let max = budget_of_millis(3000);
    let chosen = ProfileEnvironment::for_open()
        .with_unlock_budget(SdkUnlockBudget::from_crypto(max))
        .with_first_run_choice(FirstRunChoice::PasswordOnlyIfStoreCannotAnswer)
        .test_cost();
    assert_eq!(budget_of(chosen.environment()), max);
    assert_eq!(
        chosen.environment().first_run_choice(),
        FirstRunChoice::PasswordOnlyIfStoreCannotAnswer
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

/// The public setter carries the budget to the unlock chain and changes nothing
/// else of the environment (case K7).
#[test]
fn the_profile_environment_carries_the_budget_it_is_asked_for_and_nothing_else() {
    let max = budget_of_millis(3000);
    let min = budget_of_millis(250);
    for budget in [max, min, UnlockBudget::DEFAULT] {
        let open =
            ProfileEnvironment::for_open().with_unlock_budget(SdkUnlockBudget::from_crypto(budget));
        assert_eq!(budget_of(open.environment()), budget);
        assert_eq!(
            open.environment().first_run_choice(),
            FirstRunChoice::FollowSelection
        );
    }
}

/// Every entry that takes an environment opens the profile in an environment
/// with any budget of the range, the default included. That the budget reaches
/// the raise is proven where the raise is: `the_budget_that_the_builder_sets_*`
/// and the K8 tests here, and `argon2id_raise_on_open` through the public
/// entries.
#[test]
fn every_entry_opens_the_profile_in_an_environment_with_a_set_budget() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("profile.db");
    let max = budget_of_millis(3000);

    drop(Profile::open_or_create(&path, PASSWORD.as_bytes(), SEED).unwrap());
    drop(
        Profile::open_or_create_in(
            &path,
            PASSWORD.as_bytes(),
            SEED,
            &ProfileEnvironment::for_open().with_unlock_budget(SdkUnlockBudget::from_crypto(max)),
        )
        .unwrap(),
    );
    drop(
        Profile::open_existing_in(
            &path,
            PASSWORD.as_bytes(),
            &ProfileEnvironment::for_open()
                .with_unlock_budget(SdkUnlockBudget::from_crypto(budget_of_millis(250))),
        )
        .unwrap(),
    );
}

/// The linking clocks of an environment are the clocks of the linking state of
/// the profile opened in it (rule A1 of ADR 0025 section 2.8.4): the monotonic
/// clock the state reads is the one the entry was given, whichever entry opens.
#[tokio::test]
async fn the_linking_clocks_of_the_environment_are_the_ones_of_the_profile_state() {
    let directory = tempfile::tempdir().unwrap();
    let manual = ManualMonotonicClock::stopped();
    manual.advance(Duration::from_secs(7));
    let environment = ProfileEnvironment::for_open()
        .with_linking_clocks(Arc::new(SystemClock), Arc::new(manual.clone()));

    let profile = Profile::open_or_create_in(
        &directory.path().join("profile.db"),
        PASSWORD.as_bytes(),
        SEED,
        &environment,
    )
    .unwrap();

    let read = profile.linking().lock().await.monotonic_clock().now();
    assert_eq!(read, Duration::from_secs(7));
}

/// Without linking clocks the state is the platform's, and every call of the
/// environment makes a state of its own: no two profiles share one.
#[test]
fn an_environment_without_linking_clocks_makes_a_state_per_profile() {
    let environment = Environment::for_open();
    assert!(
        !environment
            .linking()
            .is_the_same_state_as(&environment.linking())
    );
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
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("profile.db");
    let key_file = directory.path().join("profile.db.rootkey");
    let seed = crate::test_seed::from_provisioning(SEED).unwrap();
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
    .with_unlock_budget(budget)
    .with_production_cost();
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

// ---- one raise attempt per process start (ADR 0002 section 2.5 step 1) ----

/// 4 GiB of RAM with plenty free: total / 8 is 512 MiB, so the policy allows
/// more steps than one and only the time budget and the attempt of the process
/// decide how far a profile is raised.
struct RoomForSeveralSteps;

impl MemoryProbe for RoomForSeveralSteps {
    fn read(&self) -> Option<MemInfo> {
        const GIB: u64 = 1024 * 1024 * 1024;
        Some(MemInfo {
            available: 64 * GIB,
            total: 4 * GIB,
        })
    }
}

const SECOND_STEP_KIB: u32 = 384 * 1024;

/// The budget that lets one open raise one 64 MiB step from the cost it
/// derives at, with a derivation that measures 900 ms (integer form of ADR 0002
/// section 2.5 step 3: 900 * 320 <= 1200 * 256 and 900 * 384 > 1200 * 256, then
/// 900 * 384 <= 1200 * 320 and 900 * 448 > 1200 * 320).
const BUDGET_FOR_ONE_STEP_MILLIS: u64 = 1200;

/// A profile at the floor in a new directory.
struct ProfileAtTheFloor {
    directory: tempfile::TempDir,
}

impl ProfileAtTheFloor {
    fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let seed = crate::test_seed::from_provisioning(SEED).unwrap();
        drop(
            Profile::open_in(
                &directory.path().join("profile.db"),
                PASSWORD.as_bytes(),
                &seed,
                &PlatformFiles,
                &quiet_environment(),
            )
            .unwrap(),
        );
        Self { directory }
    }

    /// Opens the profile in an environment made for this open, as every product
    /// entry does (each entry opens in the environment its caller built), and returns
    /// the memory cost that the key file stores afterwards.
    fn open_in_a_fresh_environment(&self, budget: UnlockBudget) -> u32 {
        let seed = crate::test_seed::from_provisioning(SEED).unwrap();
        let environment = Environment::with_ports(
            Box::new(RoomForSeveralSteps),
            Box::new(ManualMonotonicClock::stepping(MEASURED_DERIVATION)),
        )
        .with_unlock_budget(budget)
        .with_production_cost();
        drop(
            Profile::open_in(
                &self.directory.path().join("profile.db"),
                PASSWORD.as_bytes(),
                &seed,
                &PlatformFiles,
                &environment,
            )
            .unwrap(),
        );
        self.stored_kib()
    }

    fn stored_kib(&self) -> u32 {
        stored_memory_kib(&std::fs::read(self.key_file()).unwrap())
    }

    fn key_file(&self) -> std::path::PathBuf {
        self.directory.path().join("profile.db.rootkey")
    }
}

/// ADR 0002 section 2.5 step 1: at most one raise attempt per process start. A
/// process that opens its profile again makes a new environment for every open,
/// so the attempt must not live in the environment. With the gate per
/// environment the second open here would raise again, 320 to 384 MiB (the
/// control below shows that the fixture does).
#[test]
fn a_second_open_in_the_same_process_does_not_raise_again() {
    let profile = ProfileAtTheFloor::new();
    let budget = budget_of_millis(BUDGET_FOR_ONE_STEP_MILLIS);

    let after_the_first = profile.open_in_a_fresh_environment(budget);
    let after_the_second = profile.open_in_a_fresh_environment(budget);

    assert_eq!(after_the_first, FIRST_STEP_KIB, "the first open raises");
    assert_eq!(
        after_the_second, FIRST_STEP_KIB,
        "a second open in the same process raised again (ADR 0002 section 2.5 step 1: at most one attempt per process start)"
    );
}

/// The control of [`a_second_open_in_the_same_process_does_not_raise_again`]: the
/// same fixture raises a second step when the first raise was made by another
/// process, which is a thread with its own gate here. It proves that the test
/// above is not vacuous: the budget and the memory would allow the second step.
#[test]
fn the_fixture_raises_a_second_step_with_a_fresh_gate() {
    let profile = ProfileAtTheFloor::new();
    let budget = budget_of_millis(BUDGET_FOR_ONE_STEP_MILLIS);

    let after_the_first = std::thread::scope(|scope| {
        scope
            .spawn(|| profile.open_in_a_fresh_environment(budget))
            .join()
            .unwrap()
    });
    let after_the_second = profile.open_in_a_fresh_environment(budget);

    assert_eq!(after_the_first, FIRST_STEP_KIB);
    assert_eq!(after_the_second, SECOND_STEP_KIB);
}

/// An open that the time budget refuses plans no raise, so it spends nothing: a
/// slow first open must not burn the only attempt of the process (case
/// P4). Open A derives 900 ms at the default budget of 1000 ms
/// (900 * 320 > 1000 * 256, no plan); open B at 1200 ms then raises.
#[test]
fn an_open_the_budget_refuses_does_not_spend_the_attempt() {
    let profile = ProfileAtTheFloor::new();

    let after_the_refused = profile.open_in_a_fresh_environment(UnlockBudget::DEFAULT);
    let after_the_allowed =
        profile.open_in_a_fresh_environment(budget_of_millis(BUDGET_FOR_ONE_STEP_MILLIS));

    assert_eq!(after_the_refused, FLOOR_KIB, "the default budget raised");
    assert_eq!(
        after_the_allowed, FIRST_STEP_KIB,
        "a refused open spent the attempt of the process"
    );
}

/// Pin: the public test-cost setter takes nothing and changes nothing but the
/// cost.
const _: fn(ProfileEnvironment) -> ProfileEnvironment = ProfileEnvironment::test_cost;
