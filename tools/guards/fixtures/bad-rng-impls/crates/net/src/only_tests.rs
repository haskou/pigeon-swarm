// SPDX-License-Identifier: AGPL-3.0-only
#![cfg(test)]
//! A file that is test code as a whole: not scanned.

impl RngCore for Fake {}
impl SeedableRng for Fake {}
