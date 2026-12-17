// SPDX-License-Identifier: AGPL-3.0-only
// A signed own list leaves by value only as a kept list: the intended list has
// no byte exit by value (twins: `listing_grant_twins::a_kept_list_is_sent`,
// `listing_grant_twins::a_list_kept_with_no_exemption_is_sent`).
use pigeon_crypto::identity_records::device_list::observation::intended::IntendedDeviceList;

fn send(signed: IntendedDeviceList) -> Vec<u8> {
    signed.into_bytes()
}

fn main() {
    let _ = send;
}
