// SPDX-License-Identifier: AGPL-3.0-only
//! The platform side of opening a profile: memory reading, a monotonic clock
//! and the one raise attempt of this process (ADR 0002 section 2.5). Kept out
//! of `profile.rs` (PS-685) to keep that file under the size limit.
//! [`DraftEnvironment`], the public name under which a new device's draft takes
//! the same environment (PS-711, review SL-PS711 F9), lives here too.
//!
//! The monotonic clock is `pigeon_platform::monotonic::SuspendCountingClock`,
//! which counts the time the device is suspended (card PS-233); the `Instant`
//! of `std` does not on Linux, Android, macOS and iOS.

use pigeon_crypto::{
    kdf::UnlockBudget,
    local_protection::{MonotonicClock, PasswordRule, UnlockEnvironment, UpgradeGate},
};
use pigeon_platform::{
    clock::{Clock, SystemClock},
    memory::MemoryProbe,
    monotonic::SuspendCountingClock,
};

/// The platform side of the unlock chain: memory reading, a monotonic clock
/// and the one raise attempt of this process (ADR 0002 section 2.5).
///
/// The password rule is [`PasswordRule::Mandatory`]: this client only writes
/// password-only profiles, so a wrap of another mode is refused (ADR 0008
/// section 2.9 rule 1) instead of being read.
pub(crate) struct Environment {
    memory: Box<dyn MemoryProbe>,
    clock: Box<dyn MonotonicClock>,
    /// The wall clock the seed hedge of a new root key reads its process start
    /// time from (ADR 0013 section 3.2, rows 3 and 26).
    wall_clock: Box<dyn Clock>,
    gate: UpgradeGate,
}

impl Environment {
    /// The real memory reading and clock of this process. Unit tests of this
    /// crate that open a profile use [`Environment::for_open`] instead; the
    /// new device's draft takes this one through [`DraftEnvironment::system`],
    /// and its tests pass their own ports.
    pub(crate) fn system() -> Self {
        Self::with_ports(
            Box::new(pigeon_platform::memory::SystemMemoryProbe),
            Box::new(SuspendCountingClock::start()),
        )
    }

    /// The environment of [`Profile::open_or_create`] in a product build: the
    /// real memory reading and clock.
    #[cfg(not(test))]
    pub(super) fn for_open() -> Self {
        Self::system()
    }

    /// The environment of [`Profile::open_or_create`] in the unit tests of
    /// this crate: the memory reading is unknown, so the raise of ADR 0002
    /// section 2.5 is never tried. On a development machine the raise made
    /// every second open of a test derive a key at 576 MiB or more after the
    /// one at 256 MiB, and stored the raised wrap (PS-650). The Argon2id is
    /// still the real one at the production cost; the raise has its own tests,
    /// which pass a raising environment to `open_in`.
    #[cfg(test)]
    pub(super) fn for_open() -> Self {
        Self::with_ports(
            Box::new(super::test_environment::UnknownMemory),
            Box::new(SuspendCountingClock::start()),
        )
    }

    /// The environment of a confirmation by password on an open profile
    /// ([`super::Profile::authorize`]): the memory reading is unknown, so the
    /// raise of ADR 0002 section 2.5 is never tried and no wrap is rewritten by
    /// a confirmation. The advisory memory check of section 2.4 is skipped too:
    /// the profile is open, so the machine has derived the same key already.
    pub(crate) fn without_raise() -> Self {
        Self::with_ports(
            Box::new(UnreadMemory),
            Box::new(SuspendCountingClock::start()),
        )
    }

    /// An environment over the given ports, with a raise attempt not yet taken.
    pub(crate) fn with_ports(memory: Box<dyn MemoryProbe>, clock: Box<dyn MonotonicClock>) -> Self {
        Self {
            memory,
            clock,
            wall_clock: Box::new(SystemClock),
            gate: UpgradeGate::new(),
        }
    }

    /// This environment with `wall_clock` as the clock of the root key hedge
    /// (a test passes a clock that shows whether the hedge was asked for).
    #[cfg(test)]
    pub(crate) fn with_wall_clock(mut self, wall_clock: Box<dyn Clock>) -> Self {
        self.wall_clock = wall_clock;
        self
    }

    /// The wall clock of the root key hedge.
    pub(crate) fn wall_clock(&self) -> &dyn Clock {
        self.wall_clock.as_ref()
    }

    /// Runs `operation` with the [`UnlockEnvironment`] of this environment: the
    /// mandatory password rule, the memory reading and the clock it holds, the
    /// default Argon2id budget and its one raise attempt. The environment lives
    /// only for the call, so the key derivation inside it cannot keep a borrow
    /// of the ports.
    pub(crate) fn with<T>(&self, operation: impl FnOnce(&UnlockEnvironment<'_>) -> T) -> T {
        operation(&UnlockEnvironment {
            password_rule: PasswordRule::Mandatory,
            memory: self.memory.as_ref(),
            clock: self.clock.as_ref(),
            budget: UnlockBudget::DEFAULT,
            upgrade_gate: &self.gate,
        })
    }
}

/// A memory reading that reports nothing: no advisory check and no raise.
struct UnreadMemory;

impl MemoryProbe for UnreadMemory {
    fn read(&self) -> Option<pigeon_platform::memory::MemInfo> {
        None
    }
}

/// The platform side of the key derivation of a new device's draft
/// (`new_device_draft`, ADR 0025 section 2.8.5): the one `Environment` of the
/// profile, offered under a public name so the unlock chain of a draft and the
/// one of a profile cannot drift apart (review SL-PS711 F9). It times Argon2id
/// on the suspend-counting clock and refuses a wrap of another password mode,
/// exactly as the profile does.
pub struct DraftEnvironment(Environment);

impl DraftEnvironment {
    /// The real memory reading and the suspend-counting clock of this process.
    #[must_use]
    pub fn system() -> Self {
        Self(Environment::system())
    }

    /// An environment over the given ports, with a raise attempt not yet taken
    /// (a test passes a memory reading that never allows a raise).
    #[must_use]
    pub fn with_ports(memory: Box<dyn MemoryProbe>, clock: Box<dyn MonotonicClock>) -> Self {
        Self(Environment::with_ports(memory, clock))
    }

    /// This environment with `wall_clock` as the clock of the root key hedge
    /// (a test passes a clock that shows whether the hedge was asked for).
    #[cfg(test)]
    pub(crate) fn with_wall_clock(self, wall_clock: Box<dyn Clock>) -> Self {
        Self(self.0.with_wall_clock(wall_clock))
    }

    /// The shared environment the draft runs its key derivation in.
    pub(crate) const fn environment(&self) -> &Environment {
        &self.0
    }
}
