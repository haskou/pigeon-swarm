// SPDX-License-Identifier: AGPL-3.0-only
// The factor derive asks the adapter for the raw output itself: no caller
// hands one in (twin: `password_chain_purpose_twins::the_factor_comes_from_the_source`).
use pigeon_platform::keystore::{FactorSource, HardwareInput, KeyLocator};

fn raw(source: &dyn FactorSource, locator: &KeyLocator, input: HardwareInput<'_>) {
    let _ = pigeon_crypto_primitives::factor::derive(source, locator, input, &[0_u8; 32]);
}

fn main() {
    let _ = raw;
}
