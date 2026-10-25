// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::identity_records::linking_bundle::verified::VerifiedLinkingBundle;

// The witness has private fields and no public constructor but `verify`.
fn main() {
    fn forge() -> VerifiedLinkingBundle {
        VerifiedLinkingBundle {}
    }
    let _ = forge;
}
