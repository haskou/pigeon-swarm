// SPDX-License-Identifier: AGPL-3.0-only
//! Reached only through `#[cfg(test)] mod tests;`, which is no test location: scanned like product code.

impl rand_core::RngCore for Fake {}
impl rand_core::TryRng for Fake {}
