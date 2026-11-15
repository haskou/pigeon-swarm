// SPDX-License-Identifier: AGPL-3.0-only
// PS-1178 (holder SL-HOLD-PS1178 section 1): a received `pq_key_hash` claim is
// confirmed only by `AccountId` equality with verified state. It never becomes
// an `IdentityPqKeyHash`, and `AccountId::of` does not take it, so a claim
// builds no `AccountKeys` and no pin.
use pigeon_crypto::account::claim::ClaimedPqKeyHash;
use pigeon_crypto::account::{AccountId, IdentityPqKeyHash};
use pigeon_crypto::identity::IdentityPublicKey;

fn main() {
    fn convert(claim: ClaimedPqKeyHash) -> IdentityPqKeyHash {
        claim.into()
    }
    fn account(key: &IdentityPublicKey, claim: &ClaimedPqKeyHash) -> AccountId {
        AccountId::of(key, claim)
    }
    let _ = (convert, account);
}
