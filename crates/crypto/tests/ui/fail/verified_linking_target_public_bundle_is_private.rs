// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::identity_records::linking_bundle::target::VerifiedLinkingTarget;

fn main() {
    // PS-680: the target's prekey bundle is crate-private, so no caller can
    // start an unbound account-only session to the temporary identity with it.
    fn bundle(target: &VerifiedLinkingTarget) {
        let _ = target.public_bundle();
    }
    let _ = bundle;
}
