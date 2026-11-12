// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::identity_records::identity_conflict::IdentityConflict;

// A proof hands out no keys to verify with or to pin (ADR 0012 section 2.8).
fn keys_of(proof: IdentityConflict) {
    let _ = proof.keys();
}

fn main() {
    let _ = keys_of;
}
