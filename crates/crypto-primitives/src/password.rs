// SPDX-License-Identifier: AGPL-3.0-only
//! The password key of ADR 0002 sections 2.1 to 2.4: Argon2id over the NFKC
//! password bytes, inside the cost window of the header.
//!
//! The one place that names the `argon2` types. The derivation is
//! `Argon2::hash_password_into_with_memory` over a matrix allocated here,
//! fallibly and wiped on drop (section 2.4 step 3); the one-shot and PHC entry
//! points of `argon2` are refused by the shared clippy list. A [`Cost`] only
//! exists inside the window of section 2.3 (`m` from 256 MiB to 1 GiB in 64 MiB
//! steps, `t` = 3, `p` = 4) or, with the `test-support` feature, as the test
//! tuple, so no function takes a cost number. The header parse, the raise
//! policy and the free-RAM check stay in `pigeon-crypto`.

use argon2::{Algorithm, Block, Version};
use core::fmt;
use pigeon_crypto_base::secret::Secret;
use zeroize::{ZeroizeOnDrop, Zeroizing};

/// Smallest `m` of the window in KiB: 256 MiB (ADR 0002 section 2.3).
pub const MEMORY_FLOOR_KIB: u32 = 256 * 1024;
/// Largest `m` of the window in KiB: 1 GiB.
pub const MEMORY_CAP_KIB: u32 = 1024 * 1024;
/// Step of `m` in KiB: 64 MiB.
pub const MEMORY_STEP_KIB: u32 = 64 * 1024;
/// The fixed number of passes `t`.
pub const PASSES: u32 = 3;
/// The fixed number of lanes `p`.
pub const LANES: u32 = 4;
/// Length of the salt of a password wrap.
pub const SALT_LEN: usize = 16;

pub(crate) const PW_KEY_LEN: usize = 32;

/// Why a memory size is outside the window of ADR 0002 section 2.3.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CostError {
    /// `m` is below 256 MiB.
    BelowFloor,
    /// `m` is above 1 GiB.
    AboveCap,
    /// `m` is not a multiple of 64 MiB.
    NotStep,
}

impl fmt::Display for CostError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::BelowFloor => "the KDF memory is below the floor",
            Self::AboveCap => "the KDF memory is above the cap",
            Self::NotStep => "the KDF memory is not a 64 MiB step",
        })
    }
}

impl std::error::Error for CostError {}

/// The Argon2id cost of one derivation: `m` inside the window, `t` and `p`
/// fixed, or the test tuple. Built only by [`Cost::product`] and, with the
/// `test-support` feature, `Cost::test`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cost {
    memory_kib: u32,
    passes: u32,
}

impl Cost {
    /// The product cost of `memory_kib`: `t` = 3, `p` = 4.
    ///
    /// # Errors
    ///
    /// [`CostError`] below 256 MiB, above 1 GiB or off the 64 MiB step.
    pub const fn product(memory_kib: u32) -> Result<Self, CostError> {
        if memory_kib < MEMORY_FLOOR_KIB {
            Err(CostError::BelowFloor)
        } else if memory_kib > MEMORY_CAP_KIB {
            Err(CostError::AboveCap)
        } else if !memory_kib.is_multiple_of(MEMORY_STEP_KIB) {
            Err(CostError::NotStep)
        } else {
            Ok(Self {
                memory_kib,
                passes: PASSES,
            })
        }
    }

    /// The test tuple of ADR 0002 section 2.3: `m` = 16 MiB, `t` = 1, `p` = 4.
    /// It skips the `argon2-heavy` group check, because it is small enough to
    /// run outside the group.
    #[cfg(feature = "test-support")]
    #[must_use]
    #[inline(never)]
    pub const fn test() -> Self {
        Self {
            memory_kib: 16_384,
            passes: 1,
        }
    }
}

/// The output of Argon2id in a locked block. A secret type: no `Debug`,
/// `Display`, `Clone`, `Serialize`, `Deref` or byte exit; only the unlock
/// functions of this crate read it.
pub struct PwKey(Secret<[u8; PW_KEY_LEN]>);

impl ZeroizeOnDrop for PwKey {}

impl PwKey {
    /// The bytes, for the wrap key of `unlock`.
    pub(crate) fn read(&self) -> &[u8; PW_KEY_LEN] {
        self.0.expose()
    }

    /// The key of a block, for the vectors of the tests.
    #[cfg(test)]
    pub(crate) fn from_block(block: Secret<[u8; PW_KEY_LEN]>) -> Self {
        Self(block)
    }
}

/// Why no password key was made (ADR 0002 section 2.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasswordKeyError {
    /// Retryable: the matrix could not be allocated.
    AllocFailed,
    /// Argon2 refused its parameters or inputs.
    Argon2,
}

impl fmt::Display for PasswordKeyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::AllocFailed => "the password key memory could not be allocated",
            Self::Argon2 => "the password key derivation failed",
        })
    }
}

impl std::error::Error for PasswordKeyError {}

/// The Argon2id output of the start-up self-test (ADR 0001 section 2.15):
/// vector A of ADR 0002 section 2.9.1 at 1 MiB. It takes no argument and its
/// inputs are published, so it never sees a password or a salt of a profile,
/// and the 256 MiB floor of a [`Cost`] is unchanged. `None` when the matrix is
/// refused or Argon2 refuses its inputs, which is a failed self-test.
#[must_use]
pub fn known_answer() -> Option<[u8; 32]> {
    const PASSWORD: &[u8] = b"correct horse battery staple";
    const SALT: [u8; SALT_LEN] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
    const VECTOR_MEMORY_KIB: u32 = 1024;
    argon2id_core(PASSWORD, &SALT, VECTOR_MEMORY_KIB, PASSES)
        .ok()
        .map(|output| *output.expose())
}

/// Derives the password key of `password` (the NFKC bytes) and `salt` at
/// `cost`.
///
/// The caller has parsed the header and run the advisory free-RAM check before
/// this call (ADR 0002 section 2.4 steps 1 and 2). A product cost allocates at
/// most 1 GiB, fallibly.
///
/// # Errors
///
/// [`PasswordKeyError::AllocFailed`] when the matrix cannot be reserved,
/// [`PasswordKeyError::Argon2`] when Argon2 refuses its inputs.
pub fn pw_key(
    password: &[u8],
    salt: &[u8; SALT_LEN],
    cost: Cost,
) -> Result<PwKey, PasswordKeyError> {
    let key = if cost.passes == PASSES {
        argon2id(password, salt, cost.memory_kib)
    } else {
        argon2id_core(password, salt, cost.memory_kib, cost.passes)
    };
    key.map(PwKey)
}

/// Steps 3 to 6 with `t` = 3, `p` = 4 and any `memory_kib` that Argon2
/// accepts, behind the group check. [`pw_key`] calls it with a validated cost;
/// the tests also call it at 1 MiB for the fast vectors of section 2.9.
pub(crate) fn argon2id(
    password: &[u8],
    salt: &[u8],
    memory_kib: u32,
) -> Result<Secret<[u8; PW_KEY_LEN]>, PasswordKeyError> {
    // Under nextest, a derivation outside the `argon2-heavy` group fails
    // the test before the matrix is allocated (`crate::argon2_group`).
    #[cfg(any(test, feature = "test-support"))]
    crate::argon2_group::refuse_outside_group();
    argon2id_core(password, salt, memory_kib, PASSES)
}

/// Steps 3 to 6 at `memory_kib` and `passes`, with `p` = 4, and no group
/// check: the product reaches it only through [`argon2id`] and
/// [`known_answer`], at `t` = 3.
fn argon2id_core(
    password: &[u8],
    salt: &[u8],
    memory_kib: u32,
    passes: u32,
) -> Result<Secret<[u8; PW_KEY_LEN]>, PasswordKeyError> {
    let params = argon2::Params::new(memory_kib, passes, LANES, Some(PW_KEY_LEN))
        .map_err(|_| PasswordKeyError::Argon2)?;
    let mut matrix = allocate_matrix(params.block_count())?;
    let hasher = argon2::Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut pw_key = Secret::<[u8; PW_KEY_LEN]>::zeroed();
    hasher
        .hash_password_into_with_memory(password, salt, pw_key.fill_in_place(), &mut matrix[..])
        .map_err(|_| PasswordKeyError::Argon2)?;
    Ok(pw_key)
}

/// Step 3: `blocks` blocks of 1 KiB, reserved fallibly and touched page by
/// page, never `vec![...; n]` (which aborts the process when the allocator
/// refuses). The vector's capacity is exactly `blocks`, so there is no spare
/// region that `Zeroizing` would have to reach.
fn allocate_matrix(blocks: usize) -> Result<Zeroizing<Vec<Block>>, PasswordKeyError> {
    let mut matrix: Vec<Block> = Vec::new();
    matrix
        .try_reserve_exact(blocks)
        .map_err(|_| PasswordKeyError::AllocFailed)?;
    matrix.resize(blocks, Block::default());
    Ok(Zeroizing::new(matrix))
}

#[cfg(test)]
mod tests;
