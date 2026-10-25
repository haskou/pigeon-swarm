// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::identity_records::linking_bundle::bundle::LinkingBundle;
use pigeon_crypto::identity_records::linking_bundle::target::VerifiedLinkingTarget;

// A parsed bundle has no signature checked: it is not a witness.
fn main() {
    fn target(parsed: &LinkingBundle) {
        let _ = VerifiedLinkingTarget::from_verified_bundle(parsed);
    }
    let _ = target;
}
