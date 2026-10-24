// SPDX-License-Identifier: AGPL-3.0-only
//! A test target: not scanned.

struct Fake;

impl rand_core::RngCore for Fake {}
impl rand_core::CryptoRng for Fake {}
