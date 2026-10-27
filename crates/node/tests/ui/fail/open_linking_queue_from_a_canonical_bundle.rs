// SPDX-License-Identifier: AGPL-3.0-only
// SL-T610 E2: a bundle whose keys are canonical but whose signatures were not
// checked is not a witness.
use pigeon_crypto::identity_records::linking_bundle::verified::CanonicalLinkingBundle;
use pigeon_node::intro::IntroService;

fn main() {
    fn bind(service: &IntroService, unchecked: &CanonicalLinkingBundle) {
        service.open_linking_queue(unchecked);
    }
    let _ = bind;
}
