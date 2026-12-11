// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::account::{AccountId, IdentityPqKeyHash};

fn main() {
    // Key bytes as libsignal hands them over are not an `IdentityPublicKey`:
    // they have not been checked for canonical form (ADR 0001 section 2.9).
    fn hash(key: &[u8; 33], pq_key_hash: &IdentityPqKeyHash) -> AccountId {
        AccountId::of(key, pq_key_hash)
    }
    let _ = hash;
}
