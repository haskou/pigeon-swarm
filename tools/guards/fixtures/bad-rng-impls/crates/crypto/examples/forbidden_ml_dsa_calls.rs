// SPDX-License-Identifier: AGPL-3.0-only
//! Approved site (a lint negative control): `TryRng` and `TryCryptoRng` only.

struct Zeros;

impl TryRng for Zeros {}
impl TryCryptoRng for Zeros {}
impl CryptoRng for Zeros {}

fn main() {}

struct Elsewhere;
impl TryCryptoRng for Elsewhere {}
