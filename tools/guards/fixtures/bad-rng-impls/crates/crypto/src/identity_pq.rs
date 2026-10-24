// SPDX-License-Identifier: AGPL-3.0-only
//! Approved site: `TryRng` and `TryCryptoRng` only.

pub struct OneShotBlock;

impl TryRng for OneShotBlock {}
impl TryCryptoRng for OneShotBlock {}
impl RngCore for OneShotBlock {}
impl TryRng for OneShotBlock {}
macro_rules! more { ($t:ty) => { impl TryCryptoRng for $t {} }; }
