// SPDX-License-Identifier: AGPL-3.0-only
// A generated node secret or identity seed leaves the crate only sealed: no
// function draws one into the caller's hands (ADR 0031 section 5.3 rule 3;
// twin: `node_keys_twins::node_keys_are_sealed_and_opened_with_the_charter`).
use pigeon_crypto::node_keys::{NodeIdentitySeed, NodeSecret};

fn draw() {
    let _ = NodeSecret::generate();
    let _ = NodeIdentitySeed::generate_hedged();
    let _ = pigeon_crypto::node_keys::generate_node_secret();
    let _ = pigeon_crypto::node_keys::generate_identity_seed();
}

fn main() {
    let _ = draw;
}
