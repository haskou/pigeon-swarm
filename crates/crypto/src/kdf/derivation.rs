// SPDX-License-Identifier: AGPL-3.0-only
//! `pw_key`: the mandatory derivation sequence of ADR 0002 section 2.4.
//!
//! 1. the header is validated (a [`KdfHeader`] value is always inside the
//!    window, its constructors check it);
//! 2. advisory free-RAM check with [`RamPolicy::Checked`], without allocating;
//! 3. the matrix is allocated here, fallibly (`try_reserve_exact`), and every
//!    page is touched (`resize`) before hashing, inside `Zeroizing`;
//! 4. `Argon2::hash_password_into_with_memory`, the only permitted entry point;
//! 5. the matrix is wiped and freed when it drops at the end of the function;
//! 6. `pw_key` leaves only as a [`PwKey`], whose bytes only `combine.rs` reads,
//!    and the password's bytes are read only here, through the [`PasswordRead`]
//!    this file makes (card PS-863). The content of this file is held by its
//!    reviewed digest in `tests/capability_files.txt`.
//!
//! The product derives only at `t` = 3, through [`argon2id`] and its group
//! holder. The one other entry, `derive_at_test_cost`, exists only with the
//! `test-support` feature, for the test tuple of ADR 0002 section 2.3
//! (amendment 2026-11-10).

// `Argon2` and `Params` are named by full path inside `argon2id_core` only: a `use`
// of a disallowed type is itself a lint hit, outside the function's `expect`.
use argon2::{Algorithm, Block, Version};
use pigeon_platform::memory::MemInfo;
use zeroize::{ZeroizeOnDrop, Zeroizing};

use super::combine::CombineUse;
use super::header::{KdfHeader, LANES, PASSES};
use super::{BYTES_PER_KIB, RamPolicy};
use crate::kdf::KdfError;
use crate::password::Password;

/// Length of `pw_key` (ADR 0002 section 2.1).
pub(crate) const PW_KEY_LEN: usize = 32;

/// Free RAM required beyond the matrix before an unlock derivation (ADR 0002
/// section 2.4 step 2): 256 MiB.
pub(crate) const UNLOCK_HEADROOM_BYTES: u64 = 256 * 1024 * 1024;

/// This file's permission to read the bytes of a password. Its field is private
/// here, so no other module reads them through it.
pub(crate) struct PasswordRead(());

/// The output of Argon2id in a zeroizing block. A secret type: no `Debug`,
/// `Display`, `Clone`, `Serialize` or `Deref`; only `combine.rs` reads it.
pub(crate) struct PwKey(Zeroizing<[u8; PW_KEY_LEN]>);

impl ZeroizeOnDrop for PwKey {}

impl PwKey {
    /// The bytes, for the wrap key.
    pub(crate) fn read(&self, _permission: CombineUse) -> &[u8; PW_KEY_LEN] {
        &self.0
    }

    /// A key of the given bytes, for the vectors of the tests.
    #[cfg(test)]
    pub(crate) fn from_test_bytes(bytes: [u8; PW_KEY_LEN]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// The bytes, for the vectors of the tests.
    #[cfg(test)]
    pub(crate) fn test_bytes(&self) -> &[u8; PW_KEY_LEN] {
        &self.0
    }
}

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
    argon2id(
        password.read(PasswordRead(())),
        header.salt(),
        header.memory_kib(),
    )
    .map(PwKey)
}

/// Step 2: the advisory check. `Proceed` and an unknown reading pass.
fn check_free_memory(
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
/// 2026-11-10): steps 2 to 6 at the `memory_kib` and `passes` of a header that
/// `kdf::cost::test_cost` read, without the group holder, because a test-cost
/// derivation is small enough to run outside the `argon2-heavy` group. Only
/// that module calls it; it is compiled only with the `test-support` feature,
/// so no product artifact holds it (`tools/dev/product-artifact-check.sh`
/// lists its name), and it is `#[inline(never)]` so its symbol survives in
/// every artifact that holds test-cost code.
#[cfg(feature = "test-support")]
#[inline(never)]
pub(in crate::kdf) fn derive_at_test_cost(
    password: &Password,
    salt: &[u8; super::header::SALT_LEN],
    memory_kib: u32,
    passes: u32,
    memory: Option<MemInfo>,
    policy: RamPolicy,
) -> Result<PwKey, KdfError> {
    check_free_memory(memory_kib, memory, policy)?;
    argon2id_core(password.read(PasswordRead(())), salt, memory_kib, passes).map(PwKey)
}

/// Steps 3 to 6 with `t` = 3, `p` = 4 and any `memory_kib` that Argon2
/// accepts, behind the group holder. Only [`pw_key`] calls it with a validated
/// header; the tests also call it at 1 MiB for the fast vectors of section 2.9.
pub(super) fn argon2id(
    password: &[u8],
    salt: &[u8],
    memory_kib: u32,
) -> Result<Zeroizing<[u8; PW_KEY_LEN]>, KdfError> {
    // PS-832: under nextest, a derivation outside the `argon2-heavy` group fails
    // the test before the matrix is allocated (`crate::argon2_group`).
    #[cfg(any(test, feature = "test-support"))]
    crate::argon2_group::refuse_outside_group();
    argon2id_core(password, salt, memory_kib, PASSES)
}

/// Steps 3 to 6 at `memory_kib` and `passes`, with `p` = 4, and no holder: the
/// product reaches it only through [`argon2id`], at `t` = 3.
#[expect(
    clippy::disallowed_types,
    reason = "ADR 0002 section 2.4: the kdf module is the one place that builds \
              `Params` and `Argon2`, from the validated header only"
)]
fn argon2id_core(
    password: &[u8],
    salt: &[u8],
    memory_kib: u32,
    passes: u32,
) -> Result<Zeroizing<[u8; PW_KEY_LEN]>, KdfError> {
    let params = argon2::Params::new(memory_kib, passes, LANES, Some(PW_KEY_LEN))
        .map_err(|_| KdfError::Argon2)?;
    let mut matrix = allocate_matrix(params.block_count())?;
    let hasher = argon2::Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut pw_key = Zeroizing::new([0_u8; PW_KEY_LEN]);
    hasher
        .hash_password_into_with_memory(password, salt, &mut pw_key[..], &mut matrix[..])
        .map_err(|_| KdfError::Argon2)?;
    Ok(pw_key)
}

/// Step 3: `blocks` blocks of 1 KiB, reserved fallibly and touched page by
/// page, never `vec![...; n]` (which aborts the process when the allocator
/// refuses). The vector's capacity is exactly `blocks`, so there is no spare
/// region that `Zeroizing` would have to reach.
pub(super) fn allocate_matrix(blocks: usize) -> Result<Zeroizing<Vec<Block>>, KdfError> {
    let mut matrix: Vec<Block> = Vec::new();
    matrix
        .try_reserve_exact(blocks)
        .map_err(|_| KdfError::AllocFailed)?;
    matrix.resize(blocks, Block::default());
    Ok(Zeroizing::new(matrix))
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeroize::Zeroize;

    /// The hand-written `ZeroizeOnDrop` marker is bound to the field type (review
    /// SL-R-PS021 finding 2): if the field stops being a zeroizing block this does
    /// not compile.
    #[test]
    fn a_pw_key_is_held_in_zeroize_on_drop_storage() {
        fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
        const _: fn(PwKey) -> Zeroizing<[u8; PW_KEY_LEN]> = |PwKey(zeroizing)| zeroizing;
        assert_zeroize_on_drop::<Zeroizing<[u8; PW_KEY_LEN]>>();
        assert_zeroize_on_drop::<PwKey>();
    }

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

    /// PS-832, the planted test outside the group: this module is in no nextest
    /// group (`.config/nextest.toml`), so under nextest the Argon2id entry must
    /// refuse it with a message that names `argon2-heavy`; under plain `cargo
    /// test` (no `NEXTEST`) the same small derivation runs.
    #[test]
    fn the_argon2_entry_refuses_a_nextest_test_outside_the_argon2_group() {
        let outcome =
            std::panic::catch_unwind(|| argon2id(b"planted", &[7_u8; 16], 64).map(|_| ()));
        if std::env::var_os("NEXTEST").is_none() {
            assert_eq!(outcome.ok(), Some(Ok(())), "plain cargo test derives");
            return;
        }
        assert_eq!(
            std::env::var("NEXTEST_TEST_GROUP").as_deref(),
            Ok("@global"),
            "precondition: this planted test stays outside every nextest group"
        );
        let payload = outcome.expect_err("the Argon2id entry refuses a test outside its group");
        let message = payload
            .downcast_ref::<String>()
            .expect("the refusal is a formatted message");
        assert!(message.contains("`argon2-heavy`"), "{message}");
        assert!(message.contains("`@global`"), "{message}");
    }

    /// A refused reservation is an error, not an abort (section 1, `try_reserve_exact`).
    #[test]
    fn an_impossible_matrix_is_alloc_failed_not_an_abort() {
        assert_eq!(
            allocate_matrix(usize::MAX).map(|_| ()),
            Err(KdfError::AllocFailed)
        );
    }

    /// Section 2.4 step 5, the safe part of `own_buffer_matches_one_shot_and_is_wiped`:
    /// the matrix has no spare capacity, its type is `Zeroizing<Vec<Block>>`,
    /// and zeroizing a used block leaves only zero words. (Reading freed memory
    /// would need `unsafe`, which this crate forbids; the one-shot comparison is
    /// replaced by the external vectors of section 2.9, see `vectors`.)
    #[test]
    fn the_matrix_is_exactly_sized_and_its_blocks_wipe_to_zero() {
        let matrix: Zeroizing<Vec<Block>> = allocate_matrix(64).expect("64 KiB");
        assert_eq!(matrix.len(), 64);
        assert_eq!(
            matrix.capacity(),
            64,
            "no spare region outside the elements"
        );

        let mut used = Block::default();
        used.as_mut().iter_mut().for_each(|word| *word = u64::MAX);
        assert!(used.as_ref().iter().all(|word| *word == u64::MAX));
        used.zeroize();
        assert!(used.as_ref().iter().all(|word| *word == 0));
    }
}
