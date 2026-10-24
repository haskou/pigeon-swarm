// SPDX-License-Identifier: AGPL-3.0-only
//! Reached only through `#[cfg(test)] mod tests;`: test code, not scanned.

impl rand_core::RngCore for Fake {}
impl rand_core::TryRng for Fake {}
