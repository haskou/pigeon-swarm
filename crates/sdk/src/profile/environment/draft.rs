// SPDX-License-Identifier: AGPL-3.0-only
//! [`DraftEnvironment`]: the public name of the one [`Environment`], and every
//! option a caller can give an entry of a profile.

use std::sync::Arc;

use pigeon_crypto::{
    kdf::{UnlockBudget, cost::KdfCost},
    local_protection::MonotonicClock,
};
use pigeon_platform::{
    clock::{Clock, WallClock},
    memory::MemoryProbe,
};

use super::Environment;
use crate::profile::key_protection::FirstRunChoice;

/// The platform side of the key derivation of a new device's draft
/// (`new_device_draft`, ADR 0025 section 2.8.5) and of every entry of a
/// profile (`Profile::open_or_create_in` and its siblings): the one
/// `Environment` of the profile, offered under a public name so the unlock
/// chain of a draft and the one of a profile cannot drift apart. It times
/// Argon2id on the suspend-counting clock and refuses a wrap of another
/// password mode, exactly as the profile does.
///
/// It also carries every option of an open: the unlock budget, the clocks of
/// the linking state, the first-run choice, the Argon2id cost and the wall
/// clock. Each setter takes the type that bounds its value, and none takes a T1
/// store (the T1 store of a build is not a parameter of any entry).
///
/// Holds no secret; it has no `Debug`, `Display`, `Serialize` or `Default`.
pub struct DraftEnvironment(Environment);

impl DraftEnvironment {
    /// The real memory reading and the suspend-counting clock of this process.
    #[must_use]
    pub fn system() -> Self {
        Self(Environment::system())
    }

    /// The environment of the default entries of a profile
    /// ([`Profile::open_or_create`](crate::profile::Profile::open_or_create)
    /// delegates to its `_in` sibling with this value): in a product build the
    /// real memory reading and clock, and in every build the default unlock
    /// budget, a first run that follows the selection, the platform clocks for
    /// the linking state and the Argon2id cost of the build,
    /// [`KdfCost::PRODUCTION`] everywhere but in the unit tests of this crate.
    #[must_use]
    pub fn for_open() -> Self {
        Self(Environment::for_open())
    }

    /// An environment over the given ports, sharing the one raise attempt of this
    /// process (a test passes a memory reading that never allows a raise).
    #[must_use]
    pub fn with_ports(memory: Box<dyn MemoryProbe>, clock: Box<dyn MonotonicClock>) -> Self {
        Self(Environment::with_ports(memory, clock))
    }

    /// This environment at the Argon2id cost `cost`, with nothing else changed
    /// (the unlock budget, the first-run choice, the T1 store, the raise
    /// attempt and the clocks stay as they are). A profile opened or created
    /// in it reads and writes its key files at `cost` for its whole life.
    ///
    /// A product build can name only [`KdfCost::PRODUCTION`], the cost every
    /// constructor already sets; the test cost of ADR 0002 section 2.3
    /// (amendment 2026-11-10) exists only with the `test-support` feature of
    /// `pigeon-crypto`, so a test file selects it and a product cannot. No
    /// environment variable, configuration value or flag reaches this call.
    #[must_use]
    pub const fn with_kdf_cost(mut self, cost: KdfCost) -> Self {
        self.0.kdf_cost = cost;
        self
    }

    /// This environment with `budget` as the unlock time budget of the raise of
    /// the stored Argon2id memory cost (ADR 0002 section 2.5 step 3), and
    /// nothing else changed: a raised cost must keep the measured derivation
    /// time, scaled to it, within `budget`. The default is
    /// [`UnlockBudget::DEFAULT`].
    ///
    /// The budget is a value of the validated configuration, so the caller gets
    /// it from [`UnlockBudget::new`], which refuses anything outside 250 to 3000
    /// ms. It only moves the point where the raise stops: the floor of 256 MiB
    /// is never lowered, and the other limits of the raise (total RAM, free
    /// RAM, the cap) are the same.
    #[must_use]
    pub const fn with_unlock_budget(mut self, budget: UnlockBudget) -> Self {
        self.0.budget = budget;
        self
    }

    /// This environment with `clock` and `monotonic` as the clocks of the
    /// linking state of a profile opened in it, and nothing else changed: the
    /// state reads `clock` and times the wait for a reply (value LV10 of ADR
    /// 0025) on `monotonic` instead of the platform clocks, for a test that
    /// moves time by hand. The clocks are chosen before the profile exists, so
    /// no handle of the linking state can come from an earlier state: the
    /// profile has no call that replaces its one state afterwards (rule A1 of
    /// ADR 0025 section 2.8.4). `MonotonicClock` is sealed, so a product build
    /// accepts only the clocks of `pigeon-platform`.
    #[must_use]
    pub fn with_linking_clocks(
        self,
        clock: Arc<dyn Clock>,
        monotonic: Arc<dyn MonotonicClock>,
    ) -> Self {
        Self(self.0.with_linking_clocks(clock, monotonic))
    }

    /// This environment with `choice` as the first-run choice, and nothing
    /// else changed: with [`FirstRunChoice::PasswordOnlyIfStoreCannotAnswer`], a
    /// T1 set-up that the OS credential store cannot serve now, and that wrote
    /// nothing but the record of its attempt, creates a T2 profile instead (ADR
    /// 0008 section 2.3 rule 3). The explicit input of the caller, never
    /// derived from an error (rule 1); an existing profile does not read it.
    ///
    /// Readers of this choice: `Profile::open_or_create_in`,
    /// `Profile::open_or_create_as_device_in` and `Profile::check_new_in`. The
    /// entries that take a choice argument of their own replace the choice of
    /// the environment with that argument (the environment's one is not read):
    /// `MemoryDrafter::activate` and `activate_with_choice`,
    /// `RecoveryCandidate::activate` and `activate_with_choice`, and
    /// `ConfirmedIdentity::open_profile` and `open_profile_with_choice` (and
    /// their `_in` forms). A client that checks with `check_new_in` must pass
    /// the same choice to the creating entry, because the check and the
    /// creation must agree (ADR 0008 section 2.3 rule 3).
    #[must_use]
    pub fn with_first_run_choice(self, choice: FirstRunChoice) -> Self {
        Self(self.0.with_first_run_choice(choice))
    }

    /// This environment with `wall_clock` as the clock of the root key hedge
    /// (a test passes a clock that shows whether the hedge was asked for).
    #[cfg(test)]
    pub(crate) fn with_hedge_probe_clock(self, wall_clock: Box<dyn Clock>) -> Self {
        Self(self.0.with_wall_clock(wall_clock))
    }

    /// This environment with `wall_clock` as its wall clock, and nothing else
    /// changed: the clock of the root key hedge and of the rotation schedule
    /// (ADR 0021 section 2.6). A profile opened or created in it keeps the
    /// clock for its whole life.
    ///
    /// A product build can name only [`WallClock::system`], the clock every
    /// constructor already sets; the manual clock exists only with the
    /// `test-support` feature of `pigeon-platform`, so a test file selects it
    /// and a product cannot. No environment variable, configuration value or
    /// flag reaches this call.
    #[must_use]
    pub fn with_wall_clock(self, wall_clock: WallClock) -> Self {
        Self(self.0.with_platform_wall_clock(wall_clock))
    }

    /// The shared environment the draft runs its key derivation in, and its
    /// activation its set-up, its clean-up and its first open.
    pub(crate) const fn environment(&self) -> &Environment {
        &self.0
    }
}
