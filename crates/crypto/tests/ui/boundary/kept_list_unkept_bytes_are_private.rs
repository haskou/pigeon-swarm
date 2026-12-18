// SPDX-License-Identifier: AGPL-3.0-only
// The intended list has no byte accessor outside `pigeon-crypto`: a caller
// cannot copy the signed bytes before the keep turned the list into a kept
// list (twin: `listing_grant_twins::a_kept_list_is_copied_to_store`).
use pigeon_crypto::identity_records::device_list::observation::intended::IntendedDeviceList;

fn copy_before_the_keep(signed: &IntendedDeviceList) -> Vec<u8> {
    signed.bytes().to_vec()
}

fn main() {
    let _ = copy_before_the_keep;
}
