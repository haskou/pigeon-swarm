// SPDX-License-Identifier: AGPL-3.0-only
//! The `pigeon-crypto` of the randomness fixture: the draw functions of `DRAW_SITES` in `random`, the
//! hand-written generators of `RNG_IMPL_SITES` and the cases of clause (c). The library is clean, so the
//! example that links it is analysed too; every refused case sits behind `cfg(test)` and is judged in
//! the unit of the library tests.

pub mod identity_pq;
#[cfg(test)]
mod keys;
#[cfg(test)]
mod other;
pub mod random;
