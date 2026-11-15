// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::account::AccountId;
use pigeon_crypto::identity::IdentityPublicKey;

fn main() {
    // The `AccountId` commits to both identity keys (spec section 3.13.7): the
    // classical key alone names no account, so there is no one-argument form.
    fn hash(identity: &IdentityPublicKey) -> AccountId {
        AccountId::of(identity)
    }
    let _ = hash;
}
