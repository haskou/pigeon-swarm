// SPDX-License-Identifier: AGPL-3.0-only
//! The time that an unlock measured around its Argon2id derivation, for tests
//! only (holder SL-HOLD-PS1073 M2; ADR 0002 section 2.5 step 3).
//!
//! Why: the raise policy of an unlock scales the measured derivation time to the
//! larger memory cost and compares it with the unlock time budget. A test of
//! the product path that finds the stored cost unraised cannot tell a product
//! fault from a host that derives too slowly for the budget unless it sees the
//! very time the policy saw. `clippy.toml` bans the clock start in the tests of
//! the SDK, and the wall time of an open over-approximates (it holds the
//! database open and the second derivation of a raise), so the measurement is
//! recorded where the policy receives it.
//!
//! Compiled only with the `test-support` feature, which a product build never
//! enables: `tools/dev/product-artifact-check.sh` lists this module in
//! `PAC_MARKERS` and fails a product build whose artifacts carry its symbols.
//! The record hook is `#[inline(never)]` so its mangled path (`10kdf_timing`)
//! survives in every artifact that contains it.
//!
//! # Invariants
//!
//! - The slot belongs to the calling thread: an unlock that runs on another
//!   thread is not seen, so a test that reads it runs the open on its own
//!   thread.
//! - Recording never changes a result or an error: the hook is one statement
//!   placed in the unlock path, with no value flowing back.
//! - Only a duration is kept, never a password, a salt, a key or a parameter.
//! - A record replaces the earlier one, so after one unlock the slot holds the
//!   time that unlock handed to the raise policy.

use std::cell::Cell;
use std::time::Duration;

/// Runs `access` on the slot of this thread. The `thread_local!` sits inside the
/// function so it is not a macro in item position, which the public inventory
/// (`tests/it/public_inventory.rs`) refuses because it cannot see what such a macro
/// defines.
fn with_slot<T>(access: impl FnOnce(&Cell<Option<Duration>>) -> T) -> T {
    thread_local! {
        static UNLOCK_ELAPSED: Cell<Option<Duration>> = const { Cell::new(None) };
    }
    UNLOCK_ELAPSED.with(access)
}

/// Returns the time that the last unlock of this thread handed to the raise
/// policy, and empties the slot; `None` when no unlock measured one since the
/// last call of `take_unlock_elapsed` or [`reset`] (an unlock with no memory
/// reading, a no-password wrap, or a gate already taken measures
/// nothing).
#[must_use]
pub fn take_unlock_elapsed() -> Option<Duration> {
    with_slot(Cell::take)
}

/// Empties the slot of this thread.
pub fn reset() {
    with_slot(|slot| slot.set(None));
}

/// An unlock is about to hand `elapsed` to the raise policy.
#[inline(never)]
pub(crate) fn record_unlock_elapsed(elapsed: Duration) {
    with_slot(|slot| slot.set(Some(elapsed)));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kdf::{RamPolicy, UnlockBudget};
    use crate::local_protection::{
        PasswordRule, UnlockEnvironment, UpgradeGate, create_password_only, unlock_password_only,
    };
    use crate::password::Password;
    use crate::test_support::exclusive_memory_lock;
    use pigeon_platform::memory::{MemInfo, MemoryProbe};
    use pigeon_platform::monotonic::ManualMonotonicClock;

    const GIB: u64 = 1024 * 1024 * 1024;

    /// The slot is empty until a record, then holds the recorded time once.
    #[test]
    fn a_recorded_time_is_taken_once() {
        reset();
        assert_eq!(take_unlock_elapsed(), None);
        record_unlock_elapsed(Duration::from_millis(7));
        assert_eq!(take_unlock_elapsed(), Some(Duration::from_millis(7)));
        assert_eq!(take_unlock_elapsed(), None);
    }

    /// A later record replaces the earlier one, and `reset` drops it.
    #[test]
    fn a_later_record_replaces_the_earlier_one_and_reset_drops_it() {
        record_unlock_elapsed(Duration::from_millis(1));
        record_unlock_elapsed(Duration::from_millis(2));
        assert_eq!(take_unlock_elapsed(), Some(Duration::from_millis(2)));
        record_unlock_elapsed(Duration::from_millis(3));
        reset();
        assert_eq!(take_unlock_elapsed(), None);
    }

    /// A memory reading that is the same every time, or unknown.
    struct FixedReading(Option<MemInfo>);

    impl MemoryProbe for FixedReading {
        fn read(&self) -> Option<MemInfo> {
            self.0
        }
    }

    /// Room for one raise step (total / 8 is 320 MiB) and the unlock budget at
    /// its default: a derivation of up to 800 ms fits.
    fn room() -> FixedReading {
        FixedReading(Some(MemInfo {
            available: 64 * GIB,
            total: 5 * GIB / 2,
        }))
    }

    /// Creates a password-only wrap, then unlocks it with a clock that reads
    /// `step` further at every read, and returns what the unlock recorded and
    /// whether it raised. The unlock reads the clock once before and once after
    /// its derivation, so the time the raise policy gets is exactly `step`.
    fn unlock_with(
        probe: &FixedReading,
        step: Duration,
        right_password: bool,
    ) -> (Option<Duration>, bool) {
        let _lock = exclusive_memory_lock();
        let clock = ManualMonotonicClock::stepping(step);
        let gate = UpgradeGate::new();
        let environment = UnlockEnvironment {
            password_rule: PasswordRule::Mandatory,
            memory: probe,
            clock: &clock,
            budget: UnlockBudget::DEFAULT,
            upgrade_gate: &gate,
            kdf_cost: crate::kdf::cost::KdfCost::PRODUCTION,
        };
        let (_root_key, wrapped) =
            create_password_only(&Password::for_set("record my time").unwrap(), &environment)
                .unwrap();
        reset();
        let typed = if right_password {
            "record my time"
        } else {
            "record my tyme"
        };
        let unlocked = unlock_password_only(
            &wrapped,
            &Password::for_unlock(typed).unwrap(),
            RamPolicy::Checked,
            &environment,
        );
        let raised = unlocked.is_ok_and(|unlocked| unlocked.into_parts().1.is_some());
        (take_unlock_elapsed(), raised)
    }

    /// K11: the slot holds the very time that the raise policy was given.
    #[test]
    fn an_unlock_records_the_time_it_hands_to_the_raise_policy() {
        for millis in [100, 250, 400] {
            let step = Duration::from_millis(millis);
            let (recorded, raised) = unlock_with(&room(), step, true);
            assert_eq!(recorded, Some(step));
            assert!(
                raised,
                "{millis} ms scaled to 320 MiB fits the default budget"
            );
        }
    }

    /// K11: the time is the one the policy saw, also when it says no.
    #[test]
    fn an_unlock_records_the_time_when_the_policy_refuses_the_raise() {
        let step = Duration::from_millis(900);
        let (recorded, raised) = unlock_with(&room(), step, true);
        assert_eq!(recorded, Some(step));
        assert!(
            !raised,
            "900 ms scaled to 320 MiB is over the default budget"
        );
    }

    /// K11: with no memory reading the unlock times nothing, so nothing is recorded.
    #[test]
    fn an_unlock_with_an_unknown_memory_reading_records_nothing() {
        let (recorded, raised) = unlock_with(&FixedReading(None), Duration::from_millis(100), true);
        assert_eq!(recorded, None);
        assert!(!raised);
    }

    /// The time is recorded only after the tag verified: a wrong password
    /// records nothing.
    #[test]
    fn a_wrong_password_records_nothing() {
        let (recorded, raised) = unlock_with(&room(), Duration::from_millis(100), false);
        assert_eq!(recorded, None);
        assert!(!raised);
    }
}
