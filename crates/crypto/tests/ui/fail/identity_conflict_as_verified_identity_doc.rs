// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::identity_records::identity_conflict::IdentityConflict;
use pigeon_crypto::identity_records::identity_doc::VerifiedIdentityDoc;

// A proof cannot stand where a verified record is expected (ADR 0012 section 2.8).
fn as_verified(proof: &IdentityConflict) {
    let _: &VerifiedIdentityDoc = proof;
}

fn main() {
    let _ = as_verified;
}
