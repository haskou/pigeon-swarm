// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::local_protection::factor_modes::os_keychain::ExistingRootKeyT1Wrap;

fn print(token: &ExistingRootKeyT1Wrap<'_>) -> String {
    // No `Debug` (PS-973, holder SL-HOLD-PS973 4/7 H7): the token holds copies of the
    // wraps (KDF salt, nonce, sealed root key), material for an offline password
    // guess, so it never reaches a log, as `UnlockedKind` does not.
    format!("{token:?}")
}

fn main() {
    let _ = print;
}
