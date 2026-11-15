// SPDX-License-Identifier: AGPL-3.0-only
//! Exact operation counts of the constant-work checks, for tests only (card
//! PS-652; user decision 2026-10-28: constant-work properties are proved by
//! counts, not by wall-clock ratios; ADR 0021 sections 2.3, 2.5, 2.14 and ADR
//! 0025 section 2.6.1).
//!
//! Compiled only with the `test-support` feature, which a product build never
//! enables: `tools/dev/product-artifact-check.sh` lists this module in
//! `PAC_MARKERS` and fails a product build whose artifacts carry its symbols.
//! The record hooks are `#[inline(never)]` so their mangled path
//! (`10work_count`) survives in every artifact that contains them.
//!
//! # What is counted, and where
//!
//! - `classical_signature_checks`: one per `XEdDSA` signature handed to
//!   libsignal, after the canonical-scalar refusal (`s < L`), so a signature
//!   refused before the check is not counted. Sites: `CurvePublicKey::verify_xeddsa`
//!   (mailbox key, write key, the three checks of
//!   `CanonicalLinkingBundle::verify`), `dual_signature::dual_verify`,
//!   `DeviceAuthPublicKey::verify` and the signed-prekey check of the device
//!   bundle.
//! - `post_quantum_signature_checks`: one per ML-DSA-87 signature handed to
//!   `identity_pq::verify` by `dual_verify`, after the classical one passed.
//! - `canonical_key_checks`: one per curve public key that reaches the
//!   libsignal decode in `CurvePublicKey::from_serialized`, after the length and
//!   type-byte refusals. It is the one canonical-form check behind every
//!   `from_serialized` of the identity, device, mailbox and write keys, and
//!   behind the key checks of bundles and linking bundles.
//! - `hashed_bytes`: the bytes fed to SHA-256 (`BlobDigest::of`, the mailbox
//!   id, the account id, the intro queue key, the device address, the linking
//!   fingerprint, the device fingerprint, the profile image reference and the
//!   prekey batch digest), plus the SHA-512 rounds of the safety number
//!   (`SafetyNumber::between`, ADR 0001 section 2.11).
//!
//! The counts cover Pigeon's own verifiers and hash sites only. The checks that
//! libsignal makes inside session setup and message decryption (its own
//! signature and key re-checks), and every HKDF and HMAC-SHA-256 computation,
//! are not counted.
//!
//! # Invariants
//!
//! - The counts belong to the calling thread. Work that runs on another thread
//!   (a multi-thread runtime, `spawn_blocking`) is not seen: a test that counts
//!   must run the step under test on its own thread.
//! - Counting never changes a result or an error: every hook is a statement
//!   placed before the work it counts, with no value flowing back.
//! - Counts saturate instead of overflowing.

use std::cell::Cell;

/// Runs `access` on the counts of this thread. The `thread_local!` sits inside
/// the function so it is not a macro in item position, which the public
/// inventory (`tests/it/public_inventory.rs`) refuses because it cannot see what
/// such a macro defines.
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
    /// Bytes hashed with SHA-256 or, for the safety number, SHA-512.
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
pub(crate) fn record_classical_signature_check() {
    update(|counts| {
        counts.classical_signature_checks = counts.classical_signature_checks.saturating_add(1);
    });
}

/// One ML-DSA-87 signature is about to be checked.
#[inline(never)]
pub(crate) fn record_post_quantum_signature_check() {
    update(|counts| {
        counts.post_quantum_signature_checks =
            counts.post_quantum_signature_checks.saturating_add(1);
    });
}

/// One curve public key is about to be decoded and checked for canonical form.
#[inline(never)]
pub(crate) fn record_canonical_key_check() {
    update(|counts| {
        counts.canonical_key_checks = counts.canonical_key_checks.saturating_add(1);
    });
}

/// `byte_count` bytes are about to be hashed with SHA-256 or, for the safety number, SHA-512.
#[inline(never)]
pub(crate) fn record_hashed_bytes(byte_count: usize) {
    update(|counts| {
        counts.hashed_bytes = counts.hashed_bytes.saturating_add(byte_count);
    });
}

#[cfg(test)]
mod tests {
    use super::*;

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
