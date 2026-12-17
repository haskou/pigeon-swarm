// SPDX-License-Identifier: AGPL-3.0-only
// The observation of a kept list takes it by value: its exemption applies
// once, and a second observation of the same list does not compile (twin:
// `listing_grant_twins::a_kept_list_is_observed_once`).
use pigeon_crypto::identity_records::device_list::observation::anchor::OwnDeviceAnchor;
use pigeon_crypto::identity_records::device_list::observation::intended::IntendedDeviceList;
use pigeon_crypto::identity_records::device_list::observation::observed_set::ObservedSet;
use pigeon_crypto::identity_records::device_list::observation::transition::ObservedTransition;

fn twice(signed: IntendedDeviceList, observed: &ObservedSet, anchor: &OwnDeviceAnchor) {
    let _ = ObservedTransition::observe_kept(signed, observed, anchor);
    let _ = ObservedTransition::observe_kept(signed, observed, anchor);
}

fn main() {
    let _ = twice;
}
