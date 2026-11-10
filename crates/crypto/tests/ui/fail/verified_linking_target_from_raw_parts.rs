// SPDX-License-Identifier: AGPL-3.0-only
// Name reservation only: this file fails because the name never existed, so it
// does not stop a later `pub fn` from adding such a constructor. The guard that
// does is the source rule in `tests/it/linking_witness_guard.rs`, which
// reads `public_items.txt`.
use pigeon_crypto::account::AccountId;
use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_crypto::identity_records::linking_bundle::target::VerifiedLinkingTarget;
use pigeon_crypto::prekeys::PublicBundle;

// ADR 0025 section 2.8.1: no other path may build a target without a
// `DeviceList`; there is no constructor from an account, a device key or a
// prekey bundle.
fn main() {
    fn forge(
        account: &AccountId,
        device_key: &DeviceAuthPublicKey,
        bundle: &PublicBundle,
    ) -> VerifiedLinkingTarget {
        VerifiedLinkingTarget::new(account, device_key, bundle)
    }
    let _ = forge;
}
