// SPDX-License-Identifier: AGPL-3.0-only
//! The public name of the one [`Environment`], and every option a caller can give an entry of a
//! profile. Doc-dense by design: public setters document each bound; each delegates to the
//! setter of [`Environment`].

use std::sync::Arc;

use pigeon_crypto::local_protection::MonotonicClock;
use pigeon_platform::{
    clock::{Clock, WallClock},
    memory::MemoryProbe,
};

use super::{Environment, UnlockBudget};
use crate::profile::key_protection::FirstRunChoice;

/// The one `Environment` of a profile under a public name, for the key
/// derivation of a new device's draft (ADR 0025 section 2.8.5) and every entry
/// of a profile, so the two unlock chains cannot drift apart. Each setter takes
/// the type that bounds its value; none takes a T1 store. No secret, no
/// `Debug`, `Display`, `Serialize` or `Default`.
pub struct ProfileEnvironment(Environment);

impl ProfileEnvironment {
    /// The real memory reading and the suspend-counting clock of this process.
    #[must_use]
    pub fn system() -> Self {
        Self(Environment::system())
    }

    /// The environment of the default entries of a profile: the default unlock
    /// budget, a first run that follows the selection, the platform clocks and
    /// the Argon2id cost of the build (the production cost but in unit tests).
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

    /// This environment at the test Argon2id cost; a profile opened or created
    /// in it uses that cost for its whole life. The only change is the cost:
    /// the derivation is the real Argon2id. No product build has this method
    /// (ADR 0002 section 2.3): it exists only with the `test-support` feature.
    #[cfg(feature = "test-support")]
    #[inline(never)]
    #[must_use]
    pub fn test_cost(self) -> Self {
        Self(
            self.0
                .with_kdf_cost(pigeon_crypto::kdf::cost::test_cost::policy()),
        )
    }

    /// This environment with `budget` as the unlock time budget of the raise of
    /// the stored Argon2id memory cost (ADR 0002 section 2.5 step 3);
    /// [`UnlockBudget::new`] refuses anything outside 250 to 3000 ms, and the
    /// 256 MiB floor and the other raise limits stay.
    #[must_use]
    pub fn with_unlock_budget(self, budget: UnlockBudget) -> Self {
        Self(self.0.with_unlock_budget(budget.to_crypto()))
    }

    /// This environment with `clock` and `monotonic` as the linking state's clocks
    /// (reply wait, LV10 of ADR 0025), for a test that moves time by hand. They
    /// are chosen before the profile exists, so no handle of an earlier linking
    /// state survives (A1, ADR 0025 section 2.8.4); `MonotonicClock` is sealed.
    #[must_use]
    pub fn with_linking_clocks(
        self,
        clock: Arc<dyn Clock>,
        monotonic: Arc<dyn MonotonicClock>,
    ) -> Self {
        Self(self.0.with_linking_clocks(clock, monotonic))
    }

    /// This environment with `choice` as the first-run choice (ADR 0008 section
    /// 2.3 rules 1 and 3): the caller's explicit input, never derived from an
    /// error; an existing profile does not read it. It is the one carrier of the
    /// choice, so a client that checks with `check_new_in` must create in an
    /// environment with the same choice.
    #[must_use]
    pub fn with_first_run_choice(self, choice: FirstRunChoice) -> Self {
        Self(self.0.with_first_run_choice(choice))
    }

    /// This environment with `wall_clock` as the clock of the root key hedge and
    /// of the rotation schedule (ADR 0021 section 2.6), for the profile's whole
    /// life. A product can name only [`WallClock::system`]: the manual clock
    /// exists only with the `test-support` feature of `pigeon-platform`.
    #[must_use]
    pub fn with_wall_clock(self, wall_clock: WallClock) -> Self {
        Self(self.0.with_wall_clock(wall_clock))
    }

    /// This environment with `raise_starts` as what an unlock calls when it
    /// starts to raise the stored Argon2id parameters (ADR 0002 section 2.5),
    /// so a client can show that the protection is being improved. It is
    /// called at most once per open, after the password was accepted and only
    /// when a raise is planned, right before the raise's derivation, in the
    /// thread of the open; it gets nothing and its return is nothing, so it
    /// cannot stop the raise or see a secret, and a panic of it is ignored. It
    /// should return at once (send a message, set a flag): the open waits for
    /// it.
    #[must_use]
    pub fn with_raise_starts(self, raise_starts: impl Fn() + Send + Sync + 'static) -> Self {
        Self(self.0.with_raise_starts(Arc::new(raise_starts)))
    }

    /// The shared environment the draft runs its key derivation in, and its
    /// activation its set-up, its clean-up and its first open.
    pub(crate) const fn environment(&self) -> &Environment {
        &self.0
    }
}
