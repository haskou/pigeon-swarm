// SPDX-License-Identifier: AGPL-3.0-only
//! Negative control for the fail tests of the linking gate: the same imports
//! compile, and `open_linking_queue` has exactly the signature of ADR 0025
//! §2.6.2 (`&self`, `&VerifiedLinkingBundle`, no return value).
use pigeon_crypto::identity_records::linking_bundle::verified::VerifiedLinkingBundle;
use pigeon_node::intro::IntroService;

fn main() {
    let exact: fn(&IntroService, &VerifiedLinkingBundle) = IntroService::open_linking_queue;
    let _ = exact;
    fn open(service: &IntroService, witness: &VerifiedLinkingBundle) {
        service.open_linking_queue(witness);
    }
    let _ = open;
}
