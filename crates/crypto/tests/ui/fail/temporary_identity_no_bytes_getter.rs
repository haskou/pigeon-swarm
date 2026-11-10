// SPDX-License-Identifier: AGPL-3.0-only
// Name reservation only: this file fails because the name never existed, so it
// does not stop a later `pub fn` from adding such a constructor. The guard that
// does is the source rule in `tests/it/linking_witness_guard.rs`, which
// reads `public_items.txt`.
use pigeon_crypto::identity_records::linking_bundle::temporary::TemporaryIdentity;

// ADR 0025 section 2.1: no bytes getter, wrap or store. The only borrows are
// the public keys and the device key, which has no bytes getter itself.
fn main() {
    fn leak(secret: &TemporaryIdentity) -> [u8; 32] {
        secret.identity_scalar_bytes()
    }
    let _ = leak;
}
