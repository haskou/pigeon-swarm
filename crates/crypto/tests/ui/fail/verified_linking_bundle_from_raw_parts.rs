// SPDX-License-Identifier: AGPL-3.0-only
// Name reservation only: this file fails because the name never existed, so it
// does not stop a later `pub fn` from adding such a constructor. The guard that
// does is the source rule in `tests/it/linking_witness_guard.rs`, which
// reads `public_items.txt`.
use pigeon_crypto::identity_records::linking_bundle::verified::VerifiedLinkingBundle;

// No constructor takes an account, a key or bytes without the checks.
fn main() {
    fn forge(bytes: &[u8; 1881]) -> VerifiedLinkingBundle {
        VerifiedLinkingBundle::new(bytes)
    }
    let _ = forge;
}
