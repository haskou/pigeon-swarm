// SPDX-License-Identifier: AGPL-3.0-only
// PS-829 (review SL-PS804 M3, ADR 0027 section 2.3): a received own list has no
// intended change. The received path takes none, so a relay cannot pass the
// exemption a gated keep holds.
use pigeon_crypto::identity_records::AccountKeys;
use pigeon_crypto::identity_records::device_list::observation::anchor::OwnDeviceAnchor;
use pigeon_crypto::identity_records::device_list::observation::intended::IntendedDeviceList;
use pigeon_crypto::identity_records::device_list::observation::observed_set::ObservedSet;
use pigeon_crypto::identity_records::device_list::observation::transition::ObservedTransition;

fn relay(
    bytes: &[u8],
    keys: &AccountKeys,
    observed: &ObservedSet,
    anchor: &OwnDeviceAnchor,
    kept: &IntendedDeviceList,
) {
    let _ = ObservedTransition::observe_received(bytes, keys, observed, anchor, kept);
}

fn main() {
    let _ = relay;
}
