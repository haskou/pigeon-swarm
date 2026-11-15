// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::account::AccountId;

fn main() {
    // `AccountId::of` takes a validated `IdentityPublicKey` and an
    // `IdentityPqKeyHash`, never raw bytes.
    let bytes = [0_u8; 33];
    let pq_key_hash = [0_u8; 32];
    let _ = AccountId::of(&bytes, &pq_key_hash);
    let _ = AccountId::from([0_u8; 32]);
}
