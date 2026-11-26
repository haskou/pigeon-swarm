// SPDX-License-Identifier: AGPL-3.0-only
// An intended change exempts a change from its
// own-device notice, so no crate but `pigeon-crypto` can build one; outside it,
// only the signer mints one, inside the list it signs.
use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_crypto::identity_records::device_list::observation::intended::IntendedChange;

fn relay(key: &DeviceAuthPublicKey) {
    let _exempt = IntendedChange::none().listing(key);
}

fn main() {
    let _ = relay;
}
