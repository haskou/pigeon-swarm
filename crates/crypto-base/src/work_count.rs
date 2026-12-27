// SPDX-License-Identifier: AGPL-3.0-only
//! Exact operation counts of the constant-work checks, for tests only:
//! constant-work properties are proved by counts, not by wall-clock ratios (ADR
//! 0021 sections 2.3, 2.5, 2.14 and ADR 0025 section 2.6.1).
//!
//! Compiled only for this crate's tests and with the `test-support` feature,
//! which only `pigeon-crypto/test-support` enables and a product build never
//! does (`PAC_MARKERS` of `tools/dev/product-artifact-check.sh`; the hooks are
//! `#[inline(never)]`, path `10work_count`). Counted:
//! `classical_signature_checks` (after the `s < L` refusal),
//! `post_quantum_signature_checks`, `canonical_key_checks` and `hashed_bytes`,
//! at the verifiers and hash sites of `pigeon-crypto` only; libsignal's
//! internal checks, HKDF and HMAC are not counted.
//!
//! Invariants: the counts belong to the calling thread; counting never changes
//! a result or an error; counts saturate. The sites: ADR 0025 section 2.8.8.

use std::cell::Cell;

/// Runs `access` on the counts of this thread.
fn with_counts<T>(access: impl FnOnce(&Cell<WorkCounts>) -> T) -> T {
    thread_local! {
        static COUNTS: Cell<WorkCounts> = const { Cell::new(NO_WORK) };
    }
    COUNTS.with(access)
}

/// The work counted on this thread since the last [`take`] or [`reset`].
///
/// Public data: counts of operations, never inputs or keys.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WorkCounts {
    /// `XEdDSA` signatures that libsignal checked.
    pub classical_signature_checks: u32,
    /// ML-DSA-87 signatures that were checked.
    pub post_quantum_signature_checks: u32,
    /// Curve public keys that went through the canonical-form check.
    pub canonical_key_checks: u32,
    /// Bytes hashed with SHA-256, with SHA-512 for the safety number, or with
    /// BLAKE3 for a large object: its root, its blocks and their joins.
    pub hashed_bytes: usize,
}

/// No work at all.
pub const NO_WORK: WorkCounts = WorkCounts {
    classical_signature_checks: 0,
    post_quantum_signature_checks: 0,
    canonical_key_checks: 0,
    hashed_bytes: 0,
};

/// Returns the counts of this thread and resets them to zero. Call [`reset`]
/// before the step under test to drop earlier work (fixtures sign and verify
/// too), and `take` after it to read the step's own.
#[must_use]
pub fn take() -> WorkCounts {
    with_counts(|counts| counts.replace(NO_WORK))
}

/// Drops the counts of this thread.
pub fn reset() {
    with_counts(|counts| counts.set(NO_WORK));
}

/// Applies `change` to the counts of this thread.
fn update(change: impl FnOnce(&mut WorkCounts)) {
    with_counts(|cell| {
        let mut counts = cell.get();
        change(&mut counts);
        cell.set(counts);
    });
}

/// One `XEdDSA` signature is about to be checked by libsignal.
#[inline(never)]
pub fn record_classical_signature_check() {
    update(|counts| {
        counts.classical_signature_checks = counts.classical_signature_checks.saturating_add(1);
    });
}

/// One ML-DSA-87 signature is about to be checked.
#[inline(never)]
pub fn record_post_quantum_signature_check() {
    update(|counts| {
        counts.post_quantum_signature_checks =
            counts.post_quantum_signature_checks.saturating_add(1);
    });
}

/// One curve public key is about to be decoded and checked for canonical form.
#[inline(never)]
pub fn record_canonical_key_check() {
    update(|counts| {
        counts.canonical_key_checks = counts.canonical_key_checks.saturating_add(1);
    });
}

/// `byte_count` bytes are about to be hashed with one of the functions that
/// [`WorkCounts::hashed_bytes`] names.
#[inline(never)]
pub fn record_hashed_bytes(byte_count: usize) {
    update(|counts| {
        counts.hashed_bytes = counts.hashed_bytes.saturating_add(byte_count);
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `reset` drops the earlier counts of this thread, so `take` reads only later work.
    #[test]
    fn reset_drops_the_earlier_counts_of_this_thread() {
        record_hashed_bytes(7);
        record_canonical_key_check();
        reset();
        record_classical_signature_check();
        let expected = WorkCounts {
            classical_signature_checks: 1,
            ..NO_WORK
        };
        assert_eq!(take(), expected);
    }

    /// Every count stops at its maximum instead of wrapping around.
    #[test]
    fn every_count_saturates_at_its_maximum() {
        with_counts(|counts| {
            counts.set(WorkCounts {
                classical_signature_checks: u32::MAX - 1,
                post_quantum_signature_checks: u32::MAX - 1,
                canonical_key_checks: u32::MAX - 1,
                hashed_bytes: usize::MAX - 1,
            });
        });
        record_classical_signature_check();
        record_classical_signature_check();
        record_post_quantum_signature_check();
        record_post_quantum_signature_check();
        record_canonical_key_check();
        record_canonical_key_check();
        record_hashed_bytes(2);
        record_hashed_bytes(2);
        assert_eq!(
            take(),
            WorkCounts {
                classical_signature_checks: u32::MAX,
                post_quantum_signature_checks: u32::MAX,
                canonical_key_checks: u32::MAX,
                hashed_bytes: usize::MAX,
            }
        );
    }
}
