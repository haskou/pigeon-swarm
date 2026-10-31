// SPDX-License-Identifier: AGPL-3.0-only
// PS-829: nor does the join of an already verified list take an exemption; only
// `observe_kept` applies one, to the very list its signer signed.
use pigeon_crypto::identity_records::device_list::VerifiedDeviceList;
use pigeon_crypto::identity_records::device_list::observation::anchor::OwnDeviceAnchor;
use pigeon_crypto::identity_records::device_list::observation::intended::IntendedDeviceList;
use pigeon_crypto::identity_records::device_list::observation::observed_set::ObservedSet;
use pigeon_crypto::identity_records::device_list::observation::transition::ObservedTransition;

fn relay(
    list: &VerifiedDeviceList,
    observed: &ObservedSet,
    anchor: &OwnDeviceAnchor,
    kept: &IntendedDeviceList,
) {
    let _ = ObservedTransition::observe_verified(list, observed, anchor, kept);
}

fn main() {
    let _ = relay;
}
