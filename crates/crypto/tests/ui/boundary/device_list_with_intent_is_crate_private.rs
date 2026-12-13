// SPDX-License-Identifier: AGPL-3.0-only
// Only the signer that takes a unit signs an own list outside this crate: the
// signer that mints the intended change is crate-private (twin:
// `listing_grant_twins::a_grant_gives_a_unit_that_signs_once`).
use pigeon_crypto::identity_records::RecordSigner;
use pigeon_crypto::identity_records::device_list::DeviceSet;
use pigeon_crypto::identity_records::device_list::observation::intended::ListIntent;

fn without_a_unit(signer: &RecordSigner<'_>, devices: &DeviceSet) {
    let _ = signer.device_list_with_intent(2, devices, &ListIntent::default(), &[]);
}

fn main() {
    let _ = without_a_unit;
}
