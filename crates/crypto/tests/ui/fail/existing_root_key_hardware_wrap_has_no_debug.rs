// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::local_protection::factor_modes::hardware_key::ExistingRootKeyHardwareWrap;

fn print(token: &ExistingRootKeyHardwareWrap) -> String {
    // No `Debug`: the token holds copies of the wraps (KDF salt, nonce, sealed
    // root key), material for an offline password guess, so it never reaches a
    // log.
    format!("{token:?}")
}

fn main() {
    let _ = print;
}
