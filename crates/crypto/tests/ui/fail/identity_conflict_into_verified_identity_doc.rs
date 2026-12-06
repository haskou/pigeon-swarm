// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::identity_records::identity_conflict::IdentityConflict;
use pigeon_crypto::identity_records::identity_doc::VerifiedIdentityDoc;

// A proof is never a verified record: no `From` or `Into` (ADR 0012 section 2.8).
fn into_verified(proof: IdentityConflict) -> VerifiedIdentityDoc {
    proof.into()
}

fn main() {
    let _ = into_verified;
}
