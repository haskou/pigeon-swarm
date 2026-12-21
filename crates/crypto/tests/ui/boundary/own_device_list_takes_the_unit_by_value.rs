// SPDX-License-Identifier: AGPL-3.0-only
// The signer spends the unit: a reference to it is not accepted (twin:
// `listing_grant_twins::a_grant_gives_a_unit_that_signs_once`).
use pigeon_crypto::identity_records::RecordSigner;
use pigeon_crypto::identity_records::device_list::DeviceSet;
use pigeon_crypto::identity_records::device_list::observation::intended::ListIntent;
use pigeon_crypto::identity_records::listing_grant::{ListingUnit, TypedSeedAct};

fn by_reference(signer: &RecordSigner<'_>, unit: &ListingUnit<TypedSeedAct>, devices: &DeviceSet) {
    let _ = signer.own_device_list(unit, 2, devices, &ListIntent::default(), &[]);
}

fn main() {
    let _ = by_reference;
}
