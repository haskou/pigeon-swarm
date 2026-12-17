// SPDX-License-Identifier: AGPL-3.0-only
// No `Default` or `From` makes a unit out of a type parameter: inference
// cannot conjure one (twin:
// `listing_grant_twins::a_grant_gives_a_unit_that_signs_once`).
use pigeon_crypto::identity_records::RecordSigner;
use pigeon_crypto::identity_records::device_list::DeviceSet;
use pigeon_crypto::identity_records::device_list::observation::intended::ListIntent;
use pigeon_crypto::identity_records::listing_grant::TypedSeedAct;

fn conjure<T: Default>() -> T {
    T::default()
}

fn made_by_inference(signer: &RecordSigner<'_>, devices: &DeviceSet) {
    let _ =
        signer.own_device_list::<TypedSeedAct>(conjure(), 2, devices, &ListIntent::default(), &[]);
}

fn main() {
    let _ = made_by_inference;
}
