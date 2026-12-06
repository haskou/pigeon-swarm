// SPDX-License-Identifier: AGPL-3.0-only
// Name reservation only: this file fails because the name never existed, so it
// does not stop a later `pub fn` from adding such a constructor. The guard that
// does is the source rule in `tests/it/linking_witness_guard.rs`, which
// reads `public_items.txt`.
use pigeon_crypto::identity::IdentityPrivateKey;
use pigeon_crypto::identity_records::linking_bundle::temporary::sign_linking_bundle;

// ADR 0025 section 2.1: the account identity has no function that signs the
// linking bundle domain; the only signer takes a `TemporaryIdentity`.
fn main() {
    fn sign(account_identity: &IdentityPrivateKey) {
        let _ = sign_linking_bundle(account_identity, 0);
    }
    let _ = sign;
}
