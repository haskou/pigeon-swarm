// SPDX-License-Identifier: AGPL-3.0-only
//! One implementation of each generator trait, plainly spelled. The test
//! derives the expected lines from `RNG_TRAIT_NAMES`.

pub struct W;

impl RngCore for W {}
impl TryRngCore for W {}
impl CryptoRng for W {}
impl TryCryptoRng for W {}
impl SeedableRng for W {}
impl BlockRngCore for W {}
impl TryRng for W {}
impl Rng for W {}
impl Generator for W {}
impl CryptoBlockRng for W {}
impl CryptoRngCore for W {}
