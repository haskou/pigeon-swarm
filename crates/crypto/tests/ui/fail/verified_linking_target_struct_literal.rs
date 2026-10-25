// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::identity_records::linking_bundle::target::VerifiedLinkingTarget;

// A linking target cannot be written out of parts: its fields are private.
fn main() {
    fn forge() -> VerifiedLinkingTarget {
        VerifiedLinkingTarget {}
    }
    let _ = forge;
}
