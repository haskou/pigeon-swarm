// SPDX-License-Identifier: AGPL-3.0-only
//! The one function that names the banned Argon2 types.

/// A stand-in for the banned hasher type.
pub struct Hasher(pub u32);

/// Builds the hasher.
#[expect( //~ SUPPRESSION R1
    clippy::disallowed_types,
    reason = "the kdf module is the one place that builds the hasher"
)]
pub fn argon2id(password: &[u8]) -> u32 {
    let hasher = Hasher(1);
    // A range inside a pinned node is the compiler's own struct literal, not foreign code.
    let spread: u32 = (0..extent()).sum();
    // `a..=b` is a call of the core constructor `RangeInclusive::new` (SL-PS833 Q2).
    let inclusive: u32 = (0..=3_u32).sum();
    hasher.0 + spread + inclusive + u32::try_from(password.len()).unwrap_or(0)
}

/// The bound of the range: a call a reviewer never saw inside the pinned node.
fn extent() -> u32 {
    3
}
