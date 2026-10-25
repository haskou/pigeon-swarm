// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::identity_records::linking_bundle::target::VerifiedLinkingTarget;
use pigeon_crypto::identity_records::linking_bundle::verified::CanonicalLinkingBundle;

// Canonical key forms and a derived account are not a witness either: no
// signature has been checked.
fn main() {
    fn target(canonical: &CanonicalLinkingBundle) {
        let _ = VerifiedLinkingTarget::from_verified_bundle(canonical);
    }
    let _ = target;
}
