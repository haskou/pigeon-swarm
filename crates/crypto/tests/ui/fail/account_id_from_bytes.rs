// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::account::AccountId;

fn main() {
    // `AccountId::of` takes a validated `IdentityPublicKey`, never raw bytes.
    let bytes = [0_u8; 33];
    let _ = AccountId::of(&bytes);
    let _ = AccountId::from([0_u8; 32]);
}
