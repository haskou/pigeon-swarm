// SPDX-License-Identifier: AGPL-3.0-only
//! `pw_key`: the mandatory derivation sequence of ADR 0002 section 2.4.
//!
//! 1. the header is validated (a [`KdfHeader`] is always inside the window);
//! 2. advisory free-RAM check with [`RamPolicy::Checked`], without allocating;
//! 3. to 5. the matrix is allocated, `Argon2::hash_password_into_with_memory`
//!    runs and the matrix is wiped, all in `pigeon_crypto_primitives::password`,
//!    which writes `pw_key` in place into a locked block;
//! 6. `pw_key` leaves only as a `PwKey`, read only by that crate; the password is
//!    read only here, through the [`PasswordRead`] this file makes. This file is
//!    held by its digest in `tests/capability_files.txt`.
//!
//! The product derives only at `t` = 3, through the product `Cost` of the
//! header; `derive_at_test_cost` exists only with the `test-support` feature
//! (ADR 0002 section 2.3). Notes: ADR 0002 section 2.12.2, `kdf/derivation.rs`.

use pigeon_crypto_primitives::password::{self, Cost, CostError, PasswordKeyError, PwKey};
use pigeon_platform::memory::MemInfo;

use super::header::KdfHeader;
use super::{BYTES_PER_KIB, HeaderError, RamPolicy};
use crate::kdf::KdfError;
use crate::password::Password;

/// Free RAM required beyond the matrix before an unlock derivation (ADR 0002
/// section 2.4 step 2): 256 MiB.
pub(crate) const UNLOCK_HEADROOM_BYTES: u64 = 256 * 1024 * 1024;

/// This file's permission to read the bytes of a password. Its field is private
/// here, so no other module reads them through it.
pub(crate) struct PasswordRead(());

/// Derives `pw_key` from `password` with the parameters of `header`.
///
/// `memory` is the reading of the platform `MemoryProbe`; `None` (unknown)
/// skips the advisory check, as section 2.4 step 2 says.
///
/// # Errors
///
/// [`KdfError::NotEnoughMemory`] (advisory, retryable, nothing allocated),
/// [`KdfError::AllocFailed`] (retryable) or [`KdfError::Argon2`].
pub(crate) fn pw_key(
    password: &Password,
    header: &KdfHeader,
    memory: Option<MemInfo>,
    policy: RamPolicy,
) -> Result<PwKey, KdfError> {
    check_free_memory(header.memory_kib(), memory, policy)?;
    let cost = Cost::product(header.memory_kib()).map_err(header_error)?;
    password::pw_key(password.read(PasswordRead(())), header.salt(), cost).map_err(kdf_error)
}

/// The header error of a cost that a decoded header cannot carry: unreachable
/// for a [`KdfHeader`], typed so that nothing panics.
fn header_error(error: CostError) -> KdfError {
    KdfError::Header(match error {
        CostError::BelowFloor => HeaderError::MemoryBelowFloor,
        CostError::AboveCap => HeaderError::MemoryAboveCap,
        CostError::NotStep => HeaderError::MemoryNotStep,
    })
}

fn kdf_error(error: PasswordKeyError) -> KdfError {
    match error {
        PasswordKeyError::AllocFailed => KdfError::AllocFailed,
        PasswordKeyError::Argon2 => KdfError::Argon2,
    }
}

/// Step 2: the advisory check. `Proceed` and an unknown reading pass. Also the
/// first-run pre-check of a new wrap ([`super::cost::KdfCost::check_memory_for_new_wrap`]),
/// so both refuse at one threshold.
pub(in crate::kdf) fn check_free_memory(
    memory_kib: u32,
    memory: Option<MemInfo>,
    policy: RamPolicy,
) -> Result<(), KdfError> {
    let (RamPolicy::Checked, Some(reading)) = (policy, memory) else {
        return Ok(());
    };
    let needed = u64::from(memory_kib) * BYTES_PER_KIB + UNLOCK_HEADROOM_BYTES;
    if reading.available < needed {
        return Err(KdfError::NotEnoughMemory {
            needed,
            available: reading.available,
        });
    }
    Ok(())
}

/// The derivation of the test-cost policy (ADR 0002 section 2.3, amendment
/// 2026-11-10): steps 2 to 6 at the test tuple of the primitive layer
/// (`Cost::test`) that `kdf::cost::test_cost` read, without the group check,
/// because a test-cost derivation is small enough to run outside the
/// `argon2-heavy` group. Only that module calls it; it is compiled only with
/// the `test-support` feature, so no product artifact holds it
/// (`tools/dev/product-artifact-check.sh` lists its name), and it is
/// `#[inline(never)]` so its symbol survives in every artifact that holds
/// test-cost code.
#[cfg(feature = "test-support")]
#[inline(never)]
pub(in crate::kdf) fn derive_at_test_cost(
    password: &Password,
    salt: &[u8; super::header::SALT_LEN],
    memory_kib: u32,
    memory: Option<MemInfo>,
    policy: RamPolicy,
) -> Result<PwKey, KdfError> {
    check_free_memory(memory_kib, memory, policy)?;
    password::pw_key(password.read(PasswordRead(())), salt, Cost::test()).map_err(kdf_error)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reading(available_mib: u64) -> MemInfo {
        MemInfo {
            available: available_mib * 1024 * 1024,
            total: 16 * 1024 * 1024 * 1024,
        }
    }

    /// ADR 0002 section 2.4 step 2, test
    /// `derive_rejects_bad_header_before_allocating_and_checks_ram`: the RAM
    /// part (bad headers cannot reach here, `KdfHeader` validates on decode).
    #[test]
    fn the_ram_check_refuses_below_matrix_plus_headroom_without_allocating() {
        // 256 MiB matrix + 256 MiB headroom = 512 MiB.
        assert_eq!(
            check_free_memory(262_144, Some(reading(511)), RamPolicy::Checked),
            Err(KdfError::NotEnoughMemory {
                needed: 512 * 1024 * 1024,
                available: 511 * 1024 * 1024,
            })
        );
        assert_eq!(
            check_free_memory(262_144, Some(reading(512)), RamPolicy::Checked),
            Ok(())
        );
        // 1 GiB header: 1280 MiB needed.
        assert!(check_free_memory(1_048_576, Some(reading(1279)), RamPolicy::Checked).is_err());
    }

    /// Section 2.4, test `unlock_headroom_is_advisory_with_retry_path`.
    #[test]
    fn the_ram_check_is_advisory_retryable_and_skipped_by_proceed_or_unknown() {
        let refused = check_free_memory(262_144, Some(reading(100)), RamPolicy::Checked)
            .expect_err("100 MiB is too little");
        assert!(refused.is_retryable());
        assert_eq!(
            check_free_memory(262_144, Some(reading(100)), RamPolicy::Proceed),
            Ok(())
        );
        assert_eq!(check_free_memory(262_144, None, RamPolicy::Checked), Ok(()));
        assert!(KdfError::AllocFailed.is_retryable());
        assert!(!KdfError::Argon2.is_retryable());
    }

    /// The primitive layer's errors map to the retryable and final classes of
    /// section 2.4, and a cost error to its header error.
    #[test]
    fn the_primitive_errors_map_to_their_kdf_errors() {
        assert_eq!(
            kdf_error(PasswordKeyError::AllocFailed),
            KdfError::AllocFailed
        );
        assert_eq!(kdf_error(PasswordKeyError::Argon2), KdfError::Argon2);
        assert_eq!(
            header_error(CostError::BelowFloor),
            KdfError::Header(HeaderError::MemoryBelowFloor)
        );
        assert_eq!(
            header_error(CostError::AboveCap),
            KdfError::Header(HeaderError::MemoryAboveCap)
        );
        assert_eq!(
            header_error(CostError::NotStep),
            KdfError::Header(HeaderError::MemoryNotStep)
        );
    }
}
