// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::account::IdentityPqKeyHash;

fn main() {
    // An `IdentityPqKeyHash` comes only from an ML-DSA-87 public key.
    let _ = IdentityPqKeyHash::from([0_u8; 32]);
    let _ = IdentityPqKeyHash([0_u8; 32]);
}
