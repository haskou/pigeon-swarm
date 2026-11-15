// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::account::{AccountId, IdentityPqKeyHash};

fn main() {
    // A libsignal key is not an `IdentityPublicKey`: it has not been checked
    // for canonical form (ADR 0001 section 2.9).
    fn hash(key: &libsignal_protocol::PublicKey, pq_key_hash: &IdentityPqKeyHash) -> AccountId {
        AccountId::of(key, pq_key_hash)
    }
    let _ = hash;
}
