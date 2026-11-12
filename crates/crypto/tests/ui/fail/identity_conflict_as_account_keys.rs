// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::identity_records::device_list::VerifiedDeviceList;
use pigeon_crypto::identity_records::identity_conflict::IdentityConflict;

// A proof is no `AccountKeys`: no record verifies under it (ADR 0012 section 2.8).
fn verify_under(bytes: &[u8], proof: IdentityConflict) {
    let _ = VerifiedDeviceList::verify(bytes, &proof, None);
}

fn main() {
    let _ = verify_under;
}
