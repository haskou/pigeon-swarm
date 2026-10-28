// SPDX-License-Identifier: AGPL-3.0-only
//! The platform side of opening a profile: memory reading, a monotonic clock
//! and the one raise attempt of this process (ADR 0002 section 2.5). Moved out
//! of `profile.rs` unchanged (PS-685) to keep that file under the size limit.
//!
//! The monotonic clock is `pigeon_platform::monotonic::SuspendCountingClock`,
//! which counts the time the device is suspended (card PS-233); the `Instant`
//! of `std` does not on Linux, Android, macOS and iOS.

use pigeon_crypto::{
    kdf::UnlockBudget,
    local_protection::{MonotonicClock, PasswordRule, UnlockEnvironment, UpgradeGate},
};
use pigeon_platform::{memory::MemoryProbe, monotonic::SuspendCountingClock};

/// The platform side of the unlock chain: memory reading, a monotonic clock
/// and the one raise attempt of this process (ADR 0002 section 2.5).
///
/// The password rule is [`PasswordRule::Mandatory`]: this client only writes
/// password-only profiles, so a wrap of another mode is refused (ADR 0008
/// section 2.9 rule 1) instead of being read.
pub(crate) struct Environment {
    memory: Box<dyn MemoryProbe>,
    clock: Box<dyn MonotonicClock>,
    gate: UpgradeGate,
}

impl Environment {
    /// The real memory reading and clock of this process. Unit tests of this
    /// crate use [`Environment::for_open`] instead.
    #[cfg(not(test))]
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

    /// An environment over the given ports, with a raise attempt not yet taken.
    pub(crate) fn with_ports(memory: Box<dyn MemoryProbe>, clock: Box<dyn MonotonicClock>) -> Self {
        Self {
            memory,
            clock,
            gate: UpgradeGate::new(),
        }
    }

    pub(super) fn with<T>(&self, operation: impl FnOnce(&UnlockEnvironment<'_>) -> T) -> T {
        operation(&UnlockEnvironment {
            password_rule: PasswordRule::Mandatory,
            memory: self.memory.as_ref(),
            clock: self.clock.as_ref(),
            budget: UnlockBudget::DEFAULT,
            upgrade_gate: &self.gate,
        })
    }
}
