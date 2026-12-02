// SPDX-License-Identifier: AGPL-3.0-only
//! The platform side of opening a profile: memory reading, a monotonic clock,
//! the one raise attempt of this process (ADR 0002 section 2.5), the T1 store
//! of this target and the first-run choice of the caller (ADR 0008 section
//! 2.3).
//!
//! The T1 store is a field no caller fills (ADR 0008 section 2.13 rule (a)):
//! every constructor takes it from [`os_keychain_source`], which takes no
//! argument, so no caller or integration test can hand a profile another store.
//! Unit tests get `UnitKeyStore`, which answers `Absent` and refuses every
//! call, so none reaches a session bus. [`ProfileEnvironment`] (in `profile_environment`) is
//! its public name for every entry of a profile. The clock is
//! `pigeon_platform::monotonic::SuspendCountingClock`, which counts suspended
//! time (ADR 0025 section 2.8.4; `Instant` does not on every target); its
//! `start` is banned in `clippy.toml` and called at three reviewed statements
//! of this crate.

mod profile_environment;
mod unlock_budget;

use std::sync::Arc;

use pigeon_crypto::{
    clock::Timer,
    kdf::{UnlockBudget as CryptoUnlockBudget, cost::KdfCost},
    local_protection::{MonotonicClock, PasswordRule, UnlockEnvironment, UpgradeGate},
};
#[cfg(not(test))]
use pigeon_platform::keystore::os_keychain_source;
use pigeon_platform::{
    clock::{Clock, SystemClock, WallClock},
    keystore::FactorSource,
    memory::MemoryProbe,
    monotonic::SuspendCountingClock,
    timer::TokioTimer,
};

pub use self::{profile_environment::ProfileEnvironment, unlock_budget::UnlockBudget};
use super::key_protection::FirstRunChoice;
use crate::linking::OwnLinking;

/// The platform side of the unlock chain: memory reading, a monotonic clock and
/// the one raise attempt of this process (ADR 0002 section 2.5). The password
/// rule is [`PasswordRule::Mandatory`]: every wrap this client writes or reads
/// has a password, so a no-password wrap is refused (ADR 0008 section 2.9 rule
/// 1).
pub(crate) struct Environment {
    memory: Box<dyn MemoryProbe>,
    clock: Box<dyn MonotonicClock>,
    /// The wall clock of the seed hedge of a new root key (ADR 0013 section
    /// 3.2) and of the rotation schedule (ADR 0021 section 2.6).
    wall_clock: Arc<dyn Clock>,
    /// The timer of every pause and bound on a wait of a profile opened here:
    /// the native adapter, which holds no state. It is liveness only; a deadline
    /// is a read of the monotonic clock (ADR 0004 section 4).
    timer: Arc<dyn Timer>,
    /// The one raise attempt of this process ([`gate_of_this_build`]).
    gate: &'static UpgradeGate,
    /// The T1 store of this target (see the module documentation): never a
    /// parameter of a constructor.
    os_keychain: Box<dyn FactorSource>,
    /// What a first run does when the T1 store cannot answer (ADR 0008 section
    /// 2.3 rule 3); [`FirstRunChoice::FollowSelection`] unless the caller asked.
    first_run_choice: FirstRunChoice,
    /// The unlock time budget of the raise (ADR 0002 section 2.5 step 3),
    /// range-checked by [`CryptoUnlockBudget::new`], never a raw number.
    budget: CryptoUnlockBudget,
    /// The clocks of the linking state (`None` is the platform clocks), chosen
    /// before the profile exists (rule A1 of ADR 0025 section 2.8.4).
    linking_clocks: Option<LinkingClocks>,
    /// The Argon2id cost policy of this environment and of every key file read
    /// beside it (ADR 0002 section 2.3): [`kdf_cost_of_this_build`] in every
    /// constructor; only [`Environment::with_kdf_cost`] sets another, and a
    /// product caller can name no value but [`KdfCost::PRODUCTION`]. A profile
    /// keeps the cost for its whole life.
    kdf_cost: KdfCost,
}

/// The wall clock and the monotonic clock a linking state is timed by.
type LinkingClocks = (Arc<dyn Clock>, Arc<dyn MonotonicClock>);

impl Environment {
    /// The real memory reading and clock of this process; unit tests that open
    /// a profile use [`Environment::for_open`] instead.
    pub(crate) fn system() -> Self {
        // The `expect` sits on this one statement, not on the function, so
        // `clippy.toml` still bans `SuspendCountingClock::start` elsewhere here.
        #[expect(
            clippy::disallowed_methods,
            reason = "one of the three product starts of the suspend-counting clock (ADR 0025 sections 2.8.4 and 2.8.5)"
        )]
        let clock = SuspendCountingClock::start();
        Self::with_ports(
            Box::new(pigeon_platform::memory::SystemMemoryProbe),
            Box::new(clock),
        )
    }

    /// The environment of the default entries of a profile, in a product build.
    #[cfg(not(test))]
    pub(super) fn for_open() -> Self {
        Self::system()
    }

    /// The environment of
    /// [`Profile::open_or_create`](super::Profile::open_or_create) in this
    /// crate's unit tests: the memory reading is unknown, so the raise of ADR
    /// 0002 section 2.5 is never tried. The Argon2id is still the real one, at
    /// the test cost ([`kdf_cost_of_this_build`]); the raise has its own tests.
    #[cfg(test)]
    pub(super) fn for_open() -> Self {
        Self::with_ports(
            Box::new(super::test_environment::UnknownMemory),
            Box::new(pigeon_platform::monotonic::ManualMonotonicClock::stopped()),
        )
    }

    /// The environment of a confirmation by password on an open profile
    /// ([`super::Profile::authorize`]): no raise is tried and no wrap is
    /// rewritten, and the advisory memory check is skipped (the key was derived).
    pub(crate) fn without_raise() -> Self {
        // The `expect` sits on this one statement, not on the function, so
        // `clippy.toml` still bans `SuspendCountingClock::start` elsewhere here.
        #[expect(
            clippy::disallowed_methods,
            reason = "one of the three product starts of the suspend-counting clock (ADR 0025 sections 2.8.4 and 2.8.5)"
        )]
        let clock = SuspendCountingClock::start();
        Self::with_ports(Box::new(UnreadMemory), Box::new(clock))
    }

    /// An environment over the given ports, sharing the one raise attempt of
    /// this process (ADR 0002 section 2.5 step 1), so a process that opens its
    /// profile again does not raise again.
    pub(crate) fn with_ports(memory: Box<dyn MemoryProbe>, clock: Box<dyn MonotonicClock>) -> Self {
        Self {
            memory,
            clock,
            wall_clock: Arc::new(SystemClock),
            timer: Arc::new(TokioTimer),
            gate: gate_of_this_build(),
            os_keychain: os_keychain_of_this_build(),
            first_run_choice: FirstRunChoice::FollowSelection,
            budget: CryptoUnlockBudget::DEFAULT,
            linking_clocks: None,
            kdf_cost: kdf_cost_of_this_build(),
        }
    }

    /// This environment with `budget` as the unlock time budget of the raise
    /// (ADR 0002 section 2.5 step 3): the only way to leave the default.
    pub(crate) const fn with_unlock_budget(mut self, budget: CryptoUnlockBudget) -> Self {
        self.budget = budget;
        self
    }

    /// This environment with `choice` as the caller's explicit first-run choice
    /// (ADR 0008 section 2.3 rules 1 and 3).
    pub(crate) const fn with_first_run_choice(mut self, choice: FirstRunChoice) -> Self {
        self.first_run_choice = choice;
        self
    }

    /// This environment with `clock` and `monotonic` as the linking-state clocks.
    pub(crate) fn with_linking_clocks(
        mut self,
        clock: Arc<dyn Clock>,
        monotonic: Arc<dyn MonotonicClock>,
    ) -> Self {
        self.linking_clocks = Some((clock, monotonic));
        self
    }

    /// The one linking state of a profile opened in this environment.
    pub(crate) fn linking(&self) -> OwnLinking {
        match &self.linking_clocks {
            Some((clock, monotonic)) => OwnLinking::new(Arc::clone(clock), Arc::clone(monotonic)),
            None => OwnLinking::with_platform_clock(Arc::new(SystemClock)),
        }
    }

    /// This environment at the production Argon2id cost, whatever the build
    /// picks, for the unit tests of the production set (the raise, the floors).
    #[cfg(test)]
    pub(crate) const fn with_production_cost(mut self) -> Self {
        self.kdf_cost = KdfCost::PRODUCTION;
        self
    }

    /// This environment at the Argon2id cost `cost`, nothing else changed: the
    /// one setter of the cost. A product build can name only
    /// [`KdfCost::PRODUCTION`]; the test cost exists only with the
    /// `test-support` feature of `pigeon-crypto` (ADR 0002 section 2.3), so
    /// this is no runtime selector.
    pub(crate) const fn with_kdf_cost(mut self, cost: KdfCost) -> Self {
        self.kdf_cost = cost;
        self
    }

    /// The Argon2id cost policy of this environment: the one the key files of
    /// the profile are read and written under (`KeyFiles::with_kdf_cost`).
    pub(crate) const fn kdf_cost(&self) -> KdfCost {
        self.kdf_cost
    }

    /// The first-run choice.
    pub(crate) const fn first_run_choice(&self) -> FirstRunChoice {
        self.first_run_choice
    }

    /// The T1 store of this environment, the one source of the set-up, unlock and
    /// clean-up (ADR 0008 section 2.13 rule (a)); only `key_protection` calls it.
    pub(crate) fn os_keychain(&self) -> &dyn FactorSource {
        self.os_keychain.as_ref()
    }

    /// This environment with `wall_clock` as its wall clock: the one setter.
    pub(crate) fn with_wall_clock(mut self, wall_clock: WallClock) -> Self {
        self.wall_clock = Arc::new(wall_clock);
        self
    }

    /// The wall clock of the root key hedge.
    pub(crate) fn wall_clock(&self) -> &dyn Clock {
        self.wall_clock.as_ref()
    }

    /// A handle of the wall clock that a [`Profile`](super::Profile) keeps.
    pub(crate) fn wall_clock_handle(&self) -> Arc<dyn Clock> {
        Arc::clone(&self.wall_clock)
    }

    /// A handle of the timer that a [`Profile`](super::Profile) keeps.
    pub(crate) fn timer_handle(&self) -> Arc<dyn Timer> {
        Arc::clone(&self.timer)
    }

    /// Runs `operation` with the [`UnlockEnvironment`] of this environment: the
    /// mandatory password rule, the memory and clock ports, the unlock budget
    /// and the one raise attempt of this process. It lives only for the call,
    /// so the key derivation cannot keep a borrow of the ports.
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

/// The one raise attempt of a product process (ADR 0002 section 2.5 step 1: at
/// most one per process start); every [`Environment`] hands this gate to the
/// unlock, so opening profiles again or several raises at most once.
#[cfg(not(test))]
fn gate_of_this_build() -> &'static UpgradeGate {
    static PROCESS_UPGRADE_GATE: UpgradeGate = UpgradeGate::new();
    &PROCESS_UPGRADE_GATE
}

/// The raise attempt of the unit tests: one gate per test thread, kept for the
/// life of the process, so the first test that raises cannot spend the attempt
/// of every other test of a one-process `cargo test`.
#[cfg(test)]
fn gate_of_this_build() -> &'static UpgradeGate {
    thread_local! {
        static THREAD_UPGRADE_GATE: &'static UpgradeGate = Box::leak(Box::new(UpgradeGate::new()));
    }
    THREAD_UPGRADE_GATE.with(|gate| *gate)
}

/// The Argon2id cost policy of a product build: [`KdfCost::PRODUCTION`], the
/// only value that exists there; the test twin below is not compiled, so no
/// product code can name the test cost (ADR 0002 section 2.3; ADR 0004 section
/// 9). Private: the constructors of [`Environment`] are its only callers.
#[cfg(not(test))]
const fn kdf_cost_of_this_build() -> KdfCost {
    KdfCost::PRODUCTION
}

/// The Argon2id cost policy of this crate's unit tests: the test cost (`m` = 16
/// MiB, `t` = 1, no raise). A unit test of the production set takes
/// [`Environment::with_production_cost`] instead.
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

/// The T1 store of the unit tests: absent, every call refused as temporary, so no
/// test reaches a session bus (ADR 0008 section 2.13 rule (a)) unless it
/// installed a counting store (`test_environment::with_key_store`).
#[cfg(test)]
fn os_keychain_of_this_build() -> Box<dyn FactorSource> {
    super::test_environment::key_store_of_this_thread()
}

/// Pins: no constructor takes a T1 store (ADR 0008 section 2.13 rule (a)).
const _: fn() -> Environment = Environment::system;
const _: fn() -> Environment = Environment::for_open;
const _: fn(Environment, CryptoUnlockBudget) -> Environment = Environment::with_unlock_budget;
const _: fn() -> Environment = Environment::without_raise;
const _: fn(Box<dyn MemoryProbe>, Box<dyn MonotonicClock>) -> Environment = Environment::with_ports;
const _: fn(Environment, KdfCost) -> Environment = Environment::with_kdf_cost;
const _: fn(Environment, Arc<dyn Clock>, Arc<dyn MonotonicClock>) -> Environment =
    Environment::with_linking_clocks;
const _: fn() -> ProfileEnvironment = ProfileEnvironment::system;
const _: fn() -> ProfileEnvironment = ProfileEnvironment::for_open;
const _: fn(Box<dyn MemoryProbe>, Box<dyn MonotonicClock>) -> ProfileEnvironment =
    ProfileEnvironment::with_ports;
const _: fn(ProfileEnvironment, KdfCost) -> ProfileEnvironment = ProfileEnvironment::with_kdf_cost;
const _: fn(ProfileEnvironment, WallClock) -> ProfileEnvironment =
    ProfileEnvironment::with_wall_clock;
const _: fn(ProfileEnvironment, FirstRunChoice) -> ProfileEnvironment =
    ProfileEnvironment::with_first_run_choice;
const _: fn(ProfileEnvironment, UnlockBudget) -> ProfileEnvironment =
    ProfileEnvironment::with_unlock_budget;
const _: fn(ProfileEnvironment, Arc<dyn Clock>, Arc<dyn MonotonicClock>) -> ProfileEnvironment =
    ProfileEnvironment::with_linking_clocks;

/// A memory reading that reports nothing: no advisory check and no raise.
struct UnreadMemory;

impl MemoryProbe for UnreadMemory {
    fn read(&self) -> Option<pigeon_platform::memory::MemInfo> {
        None
    }
}

#[cfg(test)]
mod tests;
