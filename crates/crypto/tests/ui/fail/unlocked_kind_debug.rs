// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::local_protection::UnlockedKind;

fn print(token: UnlockedKind) {
    // No `Debug` (PS-841): the token holds copies of the wraps (KDF salt,
    // nonce, sealed root key), material for an offline password guess, so it
    // never reaches a log, as `WrappedRootKey` does not.
    println!("{token:?}");
}

fn main() {
    let _ = print;
}
