// SPDX-License-Identifier: AGPL-3.0-only
//! Raising `m` on unlock and the explicit floor re-wrap (ADR 0002 section 2.5).
//!
//! [`plan_upgrade`] is a pure function: the unlock code measures, probes and
//! calls it once, after a successful unlock. Only `m` is ever raised (`t` and
//! `p` are fixed by the header type), never lowered by the policy itself.

use std::time::Duration;

use pigeon_platform::memory::MemInfo;

use super::header::{MEMORY_CAP_KIB, MEMORY_FLOOR_KIB, MEMORY_STEP_KIB};
use super::{BYTES_PER_KIB, UnlockBudget};

/// Free RAM required beyond twice the raised matrix (ADR 0002 section 2.5
/// step 3, "free RAM"): 1 GiB.
pub(crate) const UPGRADE_HEADROOM_BYTES: u64 = 1024 * 1024 * 1024;

/// A raised `m` never passes total RAM divided by this (section 2.5 step 3).
pub(crate) const TOTAL_RAM_DIVISOR: u64 = 8;

/// The raised `m` in KiB, or `None` when no raise is allowed.
///
/// The largest multiple of 64 MiB in `(current, 1 GiB]` such that:
/// `m' ≤ total / 8`; `last_kdf_time · m' / current ≤ budget`; and
/// `available ≥ 2·m' + 1 GiB`. `None` when the reading is unknown (fail
/// closed), when `pinned` (the user chose the floor on purpose), or when no
/// step satisfies all three.
pub(crate) fn plan_upgrade(
    current_kib: u32,
    last_kdf_time: Duration,
    memory: Option<MemInfo>,
    pinned: bool,
    budget: UnlockBudget,
) -> Option<u32> {
    if pinned || current_kib == 0 {
        return None;
    }
    let reading = memory?;
    let total_cap_kib = reading.total / TOTAL_RAM_DIVISOR / BYTES_PER_KIB;
    let mut best = None;
    let mut candidate = current_kib.checked_add(MEMORY_STEP_KIB)?;
    while candidate <= MEMORY_CAP_KIB {
        if u64::from(candidate) <= total_cap_kib
            && fits_time_budget(current_kib, candidate, last_kdf_time, budget)
            && fits_free_memory(candidate, reading.available)
        {
            best = Some(candidate);
        }
        candidate += MEMORY_STEP_KIB;
    }
    best
}

/// `last · candidate / current ≤ budget`, in integer nanoseconds.
fn fits_time_budget(
    current_kib: u32,
    candidate_kib: u32,
    last: Duration,
    budget: UnlockBudget,
) -> bool {
    last.as_nanos() * u128::from(candidate_kib) <= budget.get().as_nanos() * u128::from(current_kib)
}

/// `available ≥ 2·m' + 1 GiB`.
fn fits_free_memory(candidate_kib: u32, available: u64) -> bool {
    let matrix = u64::from(candidate_kib) * BYTES_PER_KIB;
    available >= 2 * matrix + UPGRADE_HEADROOM_BYTES
}

/// `m` of the explicit "Reduce memory use" re-wrap: the spec floor, never lower.
pub(crate) const FLOOR_KIB: u32 = MEMORY_FLOOR_KIB;

#[cfg(test)]
mod tests {
    use super::*;

    const MIB: u64 = 1024 * 1024;
    const GIB: u64 = 1024 * MIB;
    const KIB_256_MIB: u32 = 256 * 1024;

    fn reading(available: u64, total: u64) -> MemInfo {
        MemInfo { available, total }
    }

    fn mib(kib: Option<u32>) -> Option<u32> {
        kib.map(|kib| kib / 1024)
    }

    fn plan(current_mib: u32, millis: u64, available: u64, total: u64) -> Option<u32> {
        mib(plan_upgrade(
            current_mib * 1024,
            Duration::from_millis(millis),
            Some(reading(available, total)),
            false,
            UnlockBudget::DEFAULT,
        ))
    }

    /// ADR 0002 section 2.5, test `upgrade_is_capped_by_total_ram_over_eight`,
    /// with the worked examples of the section.
    #[test]
    fn upgrade_is_capped_by_total_ram_over_eight() {
        // 16 GiB, 10 GiB free, 0.3 s at 256 MiB: the time budget allows 853 MiB.
        assert_eq!(plan(256, 300, 10 * GIB, 16 * GIB), Some(832));
        // The measurement VM: 3.9 GiB total, 3238 MiB free, 0.3 s: total/8 = 499 MiB.
        assert_eq!(plan(256, 300, 3238 * MIB, 3994 * MIB), Some(448));
        // A 4 GiB machine stops at 512 MiB, an 8 GiB machine reaches 1 GiB.
        assert_eq!(plan(256, 100, 64 * GIB, 4 * GIB), Some(512));
        assert_eq!(plan(256, 100, 64 * GIB, 8 * GIB), Some(1024));
        // A 2 GiB machine (total/8 = 256 MiB) is never raised.
        assert_eq!(plan(256, 100, 64 * GIB, 2 * GIB), None);
    }

    /// Section 2.5, test `upgrade_policy`.
    #[test]
    fn upgrade_policy() {
        // Unknown reading or pinned: no raise.
        assert_eq!(
            plan_upgrade(
                KIB_256_MIB,
                Duration::from_millis(100),
                None,
                false,
                UnlockBudget::DEFAULT
            ),
            None
        );
        assert_eq!(
            plan_upgrade(
                KIB_256_MIB,
                Duration::from_millis(100),
                Some(reading(64 * GIB, 64 * GIB)),
                true,
                UnlockBudget::DEFAULT
            ),
            None
        );
        // Free RAM rule: 2·320 MiB + 1 GiB = 1664 MiB needed for the first step.
        assert_eq!(plan(256, 100, 1663 * MIB, 64 * GIB), None);
        assert_eq!(plan(256, 100, 1664 * MIB, 64 * GIB), Some(320));
        // Too slow already: no step fits the 1000 ms budget.
        assert_eq!(plan(256, 900, 64 * GIB, 64 * GIB), None);
        // Already at the cap: nothing above it.
        assert_eq!(plan(1024, 10, 64 * GIB, 64 * GIB), None);
        // Never lower than the current value, from any start.
        for current in (256..=1024).step_by(64) {
            if let Some(raised) = plan(current, 10, 64 * GIB, 64 * GIB) {
                assert!(raised > current && raised <= 1024 && raised % 64 == 0);
            }
        }
    }

    #[test]
    fn a_larger_budget_allows_a_larger_step() {
        let budget = UnlockBudget::new(Duration::from_millis(3000)).expect("in range");
        let raised = plan_upgrade(
            KIB_256_MIB,
            Duration::from_millis(300),
            Some(reading(64 * GIB, 64 * GIB)),
            false,
            budget,
        );
        assert_eq!(mib(raised), Some(1024));
    }

    #[test]
    fn the_floor_is_the_spec_floor() {
        assert_eq!(FLOOR_KIB, 262_144);
    }
}
