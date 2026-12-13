// SPDX-License-Identifier: AGPL-3.0-only
//! Approved site: `RngCore` and `CryptoRng` only.

pub struct AbortingRng;

impl RngCore for AbortingRng {}
impl CryptoRng for AbortingRng {}
impl TryRng for AbortingRng {}
impl RngCore for AbortingRng {}
impl CryptoRng for ReplacementRng {}
