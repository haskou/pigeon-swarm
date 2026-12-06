// SPDX-License-Identifier: AGPL-3.0-only
// Name reservation only: this file fails because the name never existed, so it
// does not stop a later `pub fn` from adding such a constructor. The guard that
// does is the source rule in `tests/it/linking_witness_guard.rs`, which
// reads `public_items.txt`.
use pigeon_crypto::identity_records::linking_bundle::temporary::TemporaryIdentity;

// ADR 0025 section 2.1: the temporary device key has no wrap, store or general
// signing exit. It signs the intro read proof and the close proof through
// `sign_intro_read` and `sign_linking_close`, and nothing hands out the key.
fn main() {
    fn leak(identity: &TemporaryIdentity) {
        let _ = identity.device_auth_key();
    }
    let _ = leak;
}
