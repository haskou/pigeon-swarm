// SPDX-License-Identifier: AGPL-3.0-only
//! Hands out argon2 values to the fixture members so that they never write the
//! type (see `workspace/never-spelled`).

use argon2::{Algorithm, Argon2, Block, Params, Version};

/// An alias defined in a dependency (spike G1 T04c).
pub type Hasher = Argon2<'static>;

/// A hasher with minimal parameters.
#[must_use]
pub fn argon2_hasher() -> Hasher {
    Argon2::new(Algorithm::Argon2id, Version::V0x13, argon2_params())
}

/// Minimal parameters.
#[must_use]
pub fn argon2_params() -> Params {
    Params::new(1024, 3, 4, Some(32)).expect("minimal parameters are valid")
}

/// A zeroed memory matrix of the minimal size.
#[must_use]
pub fn argon2_blocks() -> Vec<Block> {
    vec![Block::default(); 1024]
}
