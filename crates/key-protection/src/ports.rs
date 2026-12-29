// SPDX-License-Identifier: AGPL-3.0-only
//! The ports of the key protection ([`Ports`]): what the platform gives to a
//! set-up, an unlock or a clean-up, borrowed from the environment of the caller
//! for one call.
//!
//! It holds no secret. The T1 store and the security chip are fields no caller of
//! this crate fills beyond the one [`T1Store`] and the one [`SecurityChip`] its
//! environment owns (ADR 0008 section 2.13 rule (a)); the password rule is always
//! mandatory.

use pigeon_crypto::{
    kdf::{UnlockBudget, cost::KdfCost},
    local_protection::{MonotonicClock, PasswordRule, UnlockEnvironment, UpgradeGate},
};
use pigeon_platform::{clock::Clock, memory::MemoryProbe};

use crate::{security_chip::SecurityChip, t1_store::T1Store, tier::FirstRunChoice};

/// The platform side of one key protection call: memory reading, a monotonic
/// clock, the one raise attempt of the process, the T1 store, the security chip,
/// the first-run choice, the wall clock of the root key hedge, the Argon2id cost policy and
/// what to call when an unlock starts a raise.
pub struct Ports<'a> {
    /// The memory reading of the advisory check and of the raise.
    pub memory: &'a dyn MemoryProbe,
    /// The monotonic clock that measures the unlock time.
    pub clock: &'a dyn MonotonicClock,
    /// The unlock time budget of the raise (ADR 0002 section 2.5 step 3).
    pub budget: UnlockBudget,
    /// The one raise attempt of the process (ADR 0002 section 2.5 step 1).
    pub upgrade_gate: &'a UpgradeGate,
    /// The Argon2id cost policy of every key file read and written (ADR 0002
    /// section 2.3).
    pub kdf_cost: KdfCost,
    /// The T1 store of this target: the one source of the set-up, unlock and
    /// clean-up.
    pub os_keychain: &'a T1Store,
    /// The security chip of this device: the one source of the hardware key of
    /// the set-up and the unlock.
    pub security_chip: &'a SecurityChip,
    /// What a first run does when the security chip or the T1 store cannot answer
    /// (ADR 0008 section 2.3 rules 1 and 3).
    pub first_run_choice: FirstRunChoice,
    /// The wall clock of the seed hedge of a new root key (ADR 0013 section
    /// 3.2).
    pub wall_clock: &'a dyn Clock,
    /// Called once by an unlock, after the root key was unwrapped and only
    /// when a raise of the parameters is planned, right before its derivation
    /// (ADR 0002 section 2.5). It gets nothing and returns nothing: it can only
    /// tell the caller that a raise runs. The call is synchronous, on the
    /// thread of the unlock, and the derivation waits for it, so it must
    /// return at once; a panic of it is ignored and the raise goes on.
    /// `&|| {}` when nobody listens.
    pub raise_starts: &'a dyn Fn(),
}

impl Ports<'_> {
    /// Runs `operation` with the [`UnlockEnvironment`] of these ports: the
    /// mandatory password rule, the memory and clock ports, the unlock budget
    /// and the one raise attempt. It lives only for the call, so the key
    /// derivation cannot keep a borrow of the ports.
    pub(crate) fn with<T>(&self, operation: impl FnOnce(&UnlockEnvironment<'_>) -> T) -> T {
        operation(&UnlockEnvironment {
            password_rule: PasswordRule::Mandatory,
            memory: self.memory,
            clock: self.clock,
            budget: self.budget,
            upgrade_gate: self.upgrade_gate,
            kdf_cost: self.kdf_cost,
        })
    }
}
