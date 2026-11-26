// SPDX-License-Identifier: AGPL-3.0-only
//! The platform side of opening a profile: memory reading, a monotonic clock,
//! the one raise attempt of this process (ADR 0002 section 2.5), the T1 store
//! of this target and the first-run choice of the caller (ADR 0008 section 2.3
//! rules 3 and 5). Kept out of `profile.rs` to keep that file under the size
//! limit.
//!
//! The T1 store is a field no caller fills (holder SL-HOLD-PS959 H2 and
//! SL-HOLD-PS959-r3 A2): every constructor takes it from
//! [`os_keychain_source`], which takes no argument, so neither a product caller
//! nor an integration test can hand a profile another store. This one field is
//! the source of every set-up, every T1 unlock and every clean-up of the
//! attempt list. The unit tests of this crate get a store that answers
//! `Absent` and refuses every call instead (`UnitKeyStore`), so no unit test
//! reaches a session bus, also on a machine that has one; a test that needs a
//! counting store installs one on its own thread (`test_environment::with_key_store`),
//! and every environment made on that thread while it runs takes it.
//! [`DraftEnvironment`], the public name under which a caller hands the same
//! environment to a profile entry or to a new device's draft, is in `draft`.
//!
//! The monotonic clock is `pigeon_platform::monotonic::SuspendCountingClock`,
//! which counts the time the device is suspended (card PS-233); the `Instant`
//! of `std` does not on Linux, Android, macOS and iOS. Its `start` is banned in
//! `clippy.toml` and called at exactly three reviewed statements of this crate:
//! the two below and `ExistingDevice::with_platform_clock`.

mod draft;

use std::sync::Arc;

use pigeon_crypto::{
    kdf::{UnlockBudget, cost::KdfCost},
    local_protection::{MonotonicClock, PasswordRule, UnlockEnvironment, UpgradeGate},
};
#[cfg(not(test))]
use pigeon_platform::keystore::os_keychain_source;
use pigeon_platform::{
    clock::{Clock, SystemClock, WallClock},
    keystore::FactorSource,
    memory::MemoryProbe,
    monotonic::SuspendCountingClock,
};

pub use self::draft::DraftEnvironment;
use super::key_protection::FirstRunChoice;
use crate::linking::OwnLinking;

/// The platform side of the unlock chain: memory reading, a monotonic clock
/// and the one raise attempt of this process (ADR 0002 section 2.5).
///
/// The password rule is [`PasswordRule::Mandatory`]: every wrap this client
/// writes or reads has a password (tier T2 password only, tier T1 password and
/// factor), so a no-password wrap is refused (ADR 0008 section 2.9 rule 1)
/// instead of being read.
pub(crate) struct Environment {
    memory: Box<dyn MemoryProbe>,
    clock: Box<dyn MonotonicClock>,
    /// The wall clock the seed hedge of a new root key reads its process start
    /// time from (ADR 0013 section 3.2, rows 3 and 26), and the rotation
    /// schedule its deadlines from (ADR 0021 section 2.6). A profile keeps a
    /// handle of it for its whole life ([`Environment::wall_clock_handle`]).
    wall_clock: Arc<dyn Clock>,
    /// The one raise attempt of this process (ADR 0002 section 2.5 step 1),
    /// shared by every environment of a build: see [`gate_of_this_build`].
    gate: &'static UpgradeGate,
    /// The T1 store of this target (see the module documentation): never a
    /// parameter of a constructor.
    os_keychain: Box<dyn FactorSource>,
    /// What a first run does when the T1 store cannot answer (ADR 0008 section
    /// 2.3 rule 3): [`FirstRunChoice::FollowSelection`] unless the caller asked
    /// for the password-only tier ([`DraftEnvironment::with_first_run_choice`]).
    first_run_choice: FirstRunChoice,
    /// The unlock time budget of the raise (ADR 0002 section 2.5 step 3):
    /// [`UnlockBudget::DEFAULT`] unless the caller asked for another one
    /// ([`DraftEnvironment::with_unlock_budget`]). A value already
    /// range-checked by [`UnlockBudget::new`], never a number or a duration of
    /// this crate.
    budget: UnlockBudget,
    /// The clocks of the linking state of a profile opened in this environment
    /// (see [`DraftEnvironment::with_linking_clocks`]): `None` is the platform
    /// clocks. Chosen before the profile exists, so no handle of the state can
    /// come from an earlier one (rule A1 of ADR 0025 section 2.8.4).
    linking_clocks: Option<LinkingClocks>,
    /// The Argon2id cost policy of this environment and of every key file read
    /// beside it (ADR 0002 section 2.3, amendment 2026-11-10): from
    /// [`kdf_cost_of_this_build`] in every constructor, never a parameter of
    /// one; only [`Environment::with_kdf_cost`] sets another, and a product
    /// caller can name no other value than [`KdfCost::PRODUCTION`]. A
    /// [`Profile`](super::Profile) keeps the cost of the environment it was
    /// opened or created in for its whole life.
    kdf_cost: KdfCost,
}

/// The wall clock and the monotonic clock a linking state is timed by.
type LinkingClocks = (Arc<dyn Clock>, Arc<dyn MonotonicClock>);

impl Environment {
    /// The real memory reading and clock of this process. Unit tests of this
    /// crate that open a profile use [`Environment::for_open`] instead; the
    /// new device's draft takes this one through [`DraftEnvironment::system`],
    /// and its tests pass their own ports.
    pub(crate) fn system() -> Self {
        // The `expect` sits on this one statement, not on the function: the keylint suppression-site rule
        // pins the statement (owner, node kind and digest, PS-765). It also proves `clippy.toml` still
        // bans `SuspendCountingClock::start` for every other call in this crate.
        #[expect(
            clippy::disallowed_methods,
            reason = "one of the three product starts of the suspend-counting clock (ADR 0025 sections 2.8.4 and 2.8.5, PS-765)"
        )]
        let clock = SuspendCountingClock::start();
        Self::with_ports(
            Box::new(pigeon_platform::memory::SystemMemoryProbe),
            Box::new(clock),
        )
    }

    /// The environment of the default entries of a profile, in a product
    /// build: the real memory reading and clock, the default unlock budget and
    /// a first run that follows the selection.
    #[cfg(not(test))]
    pub(super) fn for_open() -> Self {
        Self::system()
    }

    /// The environment of [`Profile::open_or_create`](super::Profile::open_or_create)
    /// in the unit tests of this crate: the memory reading is unknown, so the
    /// raise of ADR 0002 section 2.5 is never tried. On a development machine
    /// the raise made every second open of a test derive a key at 576 MiB or
    /// more after the one at 256 MiB, and stored the raised wrap. The Argon2id
    /// is still the real one, at the test cost of this build
    /// ([`kdf_cost_of_this_build`]); the raise has its own tests, which pass a
    /// raising environment at the production cost to `open_in`.
    #[cfg(test)]
    pub(super) fn for_open() -> Self {
        Self::with_ports(
            Box::new(super::test_environment::UnknownMemory),
            Box::new(pigeon_platform::monotonic::ManualMonotonicClock::stopped()),
        )
    }

    /// The environment of a confirmation by password on an open profile
    /// ([`super::Profile::authorize`]): the memory reading is unknown, so the
    /// raise of ADR 0002 section 2.5 is never tried and no wrap is rewritten by
    /// a confirmation. The advisory memory check of section 2.4 is skipped too:
    /// the profile is open, so the machine has derived the same key already.
    pub(crate) fn without_raise() -> Self {
        // The `expect` sits on this one statement, not on the function: the keylint suppression-site rule
        // pins the statement (owner, node kind and digest, PS-765). It also proves `clippy.toml` still
        // bans `SuspendCountingClock::start` for every other call in this crate.
        #[expect(
            clippy::disallowed_methods,
            reason = "one of the three product starts of the suspend-counting clock (ADR 0025 sections 2.8.4 and 2.8.5, PS-765)"
        )]
        let clock = SuspendCountingClock::start();
        Self::with_ports(Box::new(UnreadMemory), Box::new(clock))
    }

    /// An environment over the given ports, sharing the one raise attempt of
    /// this process (ADR 0002 section 2.5 step 1; it is not a new attempt per
    /// environment, so a process that opens its profile again does not raise
    /// again), the T1 store of this build and a first run that follows the
    /// selection.
    pub(crate) fn with_ports(memory: Box<dyn MemoryProbe>, clock: Box<dyn MonotonicClock>) -> Self {
        Self {
            memory,
            clock,
            wall_clock: Arc::new(SystemClock),
            gate: gate_of_this_build(),
            os_keychain: os_keychain_of_this_build(),
            first_run_choice: FirstRunChoice::FollowSelection,
            budget: UnlockBudget::DEFAULT,
            linking_clocks: None,
            kdf_cost: kdf_cost_of_this_build(),
        }
    }

    /// This environment with `budget` as the unlock time budget of the raise (ADR
    /// 0002 section 2.5 step 3). The only way to leave the default, and it takes
    /// the range-checked [`UnlockBudget`], so no raw number or duration reaches
    /// the raise; the constructors above have no parameter for it.
    pub(crate) const fn with_unlock_budget(mut self, budget: UnlockBudget) -> Self {
        self.budget = budget;
        self
    }

    /// This environment with `choice` as the first-run choice: the explicit
    /// input of the caller, never derived from an error (ADR 0008 section 2.3
    /// rules 1 and 3, holder SL-HOLD-PS959-r3 A3).
    pub(crate) const fn with_first_run_choice(mut self, choice: FirstRunChoice) -> Self {
        self.first_run_choice = choice;
        self
    }

    /// This environment with `clock` and `monotonic` as the clocks of the
    /// linking state of a profile opened in it; see
    /// [`DraftEnvironment::with_linking_clocks`].
    pub(crate) fn with_linking_clocks(
        mut self,
        clock: Arc<dyn Clock>,
        monotonic: Arc<dyn MonotonicClock>,
    ) -> Self {
        self.linking_clocks = Some((clock, monotonic));
        self
    }

    /// The one linking state of a profile opened in this environment: timed on
    /// the clocks of [`Environment::with_linking_clocks`], or on the platform
    /// clocks when none was given.
    pub(crate) fn linking(&self) -> OwnLinking {
        match &self.linking_clocks {
            Some((clock, monotonic)) => OwnLinking::new(Arc::clone(clock), Arc::clone(monotonic)),
            None => OwnLinking::with_platform_clock(Arc::new(SystemClock)),
        }
    }

    /// This environment at the production Argon2id cost, whatever the build
    /// picks: the unit tests of the production set (the raise, the floor and
    /// window refusals, the end-to-end open of this crate) read and write
    /// product wraps through it.
    #[cfg(test)]
    pub(crate) const fn with_production_cost(mut self) -> Self {
        self.kdf_cost = KdfCost::PRODUCTION;
        self
    }

    /// This environment at the Argon2id cost `cost`, and nothing else changed
    /// (budget, first-run choice, T1 store, raise gate and clocks stay): the
    /// one setter of the cost. A product build can name only
    /// [`KdfCost::PRODUCTION`]; the test cost exists only with the
    /// `test-support` feature of `pigeon-crypto` (ADR 0002 section 2.3,
    /// amendment 2026-11-10), so this is no runtime selector.
    pub(crate) const fn with_kdf_cost(mut self, cost: KdfCost) -> Self {
        self.kdf_cost = cost;
        self
    }

    /// The Argon2id cost policy of this environment: the one the key files of
    /// the profile are read and written under (`KeyFiles::with_kdf_cost`).
    pub(crate) const fn kdf_cost(&self) -> KdfCost {
        self.kdf_cost
    }

    /// The first-run choice of this call.
    pub(crate) const fn first_run_choice(&self) -> FirstRunChoice {
        self.first_run_choice
    }

    /// The T1 store of this environment: the one source of the set-up, the T1
    /// unlock and the clean-up of a profile (holder SL-HOLD-PS959-r3 A2). Only
    /// `key_protection` calls its methods (the bans of `clippy.toml`).
    pub(crate) fn os_keychain(&self) -> &dyn FactorSource {
        self.os_keychain.as_ref()
    }

    /// This environment with `wall_clock` as the clock of the root key hedge
    /// (a test passes a clock that shows whether the hedge was asked for).
    #[cfg(test)]
    pub(crate) fn with_wall_clock(mut self, wall_clock: Box<dyn Clock>) -> Self {
        self.wall_clock = Arc::from(wall_clock);
        self
    }

    /// This environment with `wall_clock` as its wall clock: the product form
    /// of the setter, which takes the [`WallClock`] of the platform crate (the
    /// real clock in a product build, see there).
    pub(crate) fn with_platform_wall_clock(mut self, wall_clock: WallClock) -> Self {
        self.wall_clock = Arc::new(wall_clock);
        self
    }

    /// The wall clock of the root key hedge.
    pub(crate) fn wall_clock(&self) -> &dyn Clock {
        self.wall_clock.as_ref()
    }

    /// A handle of the wall clock, which a [`Profile`](super::Profile) keeps
    /// for its life: the rotation schedule reads its deadlines from it.
    pub(crate) fn wall_clock_handle(&self) -> Arc<dyn Clock> {
        Arc::clone(&self.wall_clock)
    }

    /// Runs `operation` with the [`UnlockEnvironment`] of this environment: the
    /// mandatory password rule, the memory reading and the clock it holds, the
    /// unlock budget it was given (the default unless
    /// [`Environment::with_unlock_budget`] set another) and the one raise attempt
    /// of this process.
    /// The environment lives only for the call, so the key derivation inside it
    /// cannot keep a borrow of the ports.
    pub(crate) fn with<T>(&self, operation: impl FnOnce(&UnlockEnvironment<'_>) -> T) -> T {
        operation(&UnlockEnvironment {
            password_rule: PasswordRule::Mandatory,
            memory: self.memory.as_ref(),
            clock: self.clock.as_ref(),
            budget: self.budget,
            upgrade_gate: self.gate,
            kdf_cost: self.kdf_cost,
        })
    }
}

/// The one raise attempt of a product process (ADR 0002 section 2.5 step 1:
/// "at most one raise attempt per process start", holder SL-HOLD-PS1074). Every
/// [`Environment`] of the process hands this gate to the unlock, so a process that
/// locks and opens its profiles again, or opens several, raises at most once: the
/// upward-only hardening of a later open waits for the next start.
#[cfg(not(test))]
fn gate_of_this_build() -> &'static UpgradeGate {
    static PROCESS_UPGRADE_GATE: UpgradeGate = UpgradeGate::new();
    &PROCESS_UPGRADE_GATE
}

/// The raise attempt of the unit tests of this crate: one gate per test thread,
/// made once and kept for the life of the process. A process-wide gate would let
/// the first test that raises spend the attempt of every other test of a
/// one-process `cargo test`, while one gate per thread keeps each test as
/// independent as it is under `nextest`, and still shared by every environment
/// that the test makes (`environment::tests`, holder SL-HOLD-PS1074 P2).
#[cfg(test)]
fn gate_of_this_build() -> &'static UpgradeGate {
    thread_local! {
        static THREAD_UPGRADE_GATE: &'static UpgradeGate = Box::leak(Box::new(UpgradeGate::new()));
    }
    THREAD_UPGRADE_GATE.with(|gate| *gate)
}

/// The Argon2id cost policy of a product build: [`KdfCost::PRODUCTION`], the
/// only value that exists there. The policy of the unit tests is chosen by the
/// twin below, which a product build does not compile, so no product code can
/// name the test cost (ADR 0002 section 2.3, amendment 2026-11-10; ADR 0004
/// section 9).
///
/// Private to this module: the constructors of [`Environment`] are its only
/// product callers, so a key file of a profile is never read or written under
/// a cost the profile was not opened at (the profile keeps the cost of its
/// environment, `Profile::kdf_cost`).
#[cfg(not(test))]
const fn kdf_cost_of_this_build() -> KdfCost {
    KdfCost::PRODUCTION
}

/// The Argon2id cost policy of the unit tests of this crate: the test cost
/// (`m` = 16 MiB, `t` = 1, no raise), so a profile opened in a unit test is
/// written and read at that cost. A unit test of the production set takes
/// [`Environment::with_production_cost`] instead. The unit tests that read a
/// key file without a profile at hand name it too, so it is crate-visible
/// here only.
#[cfg(test)]
pub(crate) fn kdf_cost_of_this_build() -> KdfCost {
    pigeon_crypto::kdf::cost::test_cost::policy()
}

/// The T1 store of a product build: the adapter of this target, from the one
/// source function (ADR 0008 section 2.3 rule 5 (a)).
#[cfg(not(test))]
fn os_keychain_of_this_build() -> Box<dyn FactorSource> {
    Box::new(os_keychain_source())
}

/// The T1 store of the unit tests of this crate: absent, and every call refused
/// as temporary, so no unit test reaches a session bus (holder SL-HOLD-PS959-r3
/// A2), unless the test installed a counting store on its thread
/// (`test_environment::with_key_store`).
#[cfg(test)]
fn os_keychain_of_this_build() -> Box<dyn FactorSource> {
    super::test_environment::key_store_of_this_thread()
}

/// Pins of the constructors (holder SL-HOLD-PS959-r3 6/8): none takes a T1
/// store, so no caller can pass one.
const _: fn() -> Environment = Environment::system;
const _: fn() -> Environment = Environment::for_open;
const _: fn(Environment, UnlockBudget) -> Environment = Environment::with_unlock_budget;
const _: fn() -> Environment = Environment::without_raise;
const _: fn(Box<dyn MemoryProbe>, Box<dyn MonotonicClock>) -> Environment = Environment::with_ports;
const _: fn(Environment, KdfCost) -> Environment = Environment::with_kdf_cost;
const _: fn(Environment, Arc<dyn Clock>, Arc<dyn MonotonicClock>) -> Environment =
    Environment::with_linking_clocks;
const _: fn() -> DraftEnvironment = DraftEnvironment::system;
const _: fn() -> DraftEnvironment = DraftEnvironment::for_open;
const _: fn(Box<dyn MemoryProbe>, Box<dyn MonotonicClock>) -> DraftEnvironment =
    DraftEnvironment::with_ports;
const _: fn(DraftEnvironment, KdfCost) -> DraftEnvironment = DraftEnvironment::with_kdf_cost;
const _: fn(DraftEnvironment, WallClock) -> DraftEnvironment = DraftEnvironment::with_wall_clock;
const _: fn(DraftEnvironment, FirstRunChoice) -> DraftEnvironment =
    DraftEnvironment::with_first_run_choice;
const _: fn(DraftEnvironment, UnlockBudget) -> DraftEnvironment =
    DraftEnvironment::with_unlock_budget;
const _: fn(DraftEnvironment, Arc<dyn Clock>, Arc<dyn MonotonicClock>) -> DraftEnvironment =
    DraftEnvironment::with_linking_clocks;

/// A memory reading that reports nothing: no advisory check and no raise.
struct UnreadMemory;

impl MemoryProbe for UnreadMemory {
    fn read(&self) -> Option<pigeon_platform::memory::MemInfo> {
        None
    }
}

#[cfg(test)]
mod tests;
