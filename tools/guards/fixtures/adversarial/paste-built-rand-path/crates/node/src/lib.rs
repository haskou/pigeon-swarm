// SPDX-License-Identifier: AGPL-3.0-only
//! Adversarial fixture crate: the draw is spelled in two pieces.

/// Draws from `ThreadRng` through a path that exists only after expansion.
pub fn token() -> u64 {
    paste::paste! { rand::[<ran dom>]() }
}

/// The plain spelling of the same draw, so the pin proves the scan runs.
pub fn plain() -> u64 {
    rand::random()
}
