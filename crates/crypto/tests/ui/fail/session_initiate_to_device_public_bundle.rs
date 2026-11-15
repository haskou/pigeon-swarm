// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::registration_id::RegistrationId;
use std::sync::Arc;

use pigeon_crypto::clock::Clock;
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::identity::IdentityPrivateKey;
use pigeon_crypto::identity_records::AccountKeys;
use pigeon_crypto::identity_records::device_list::RemoteDevice;
use pigeon_crypto::prekeys::PublicBundle;
use pigeon_crypto::session::Session;

fn main() {
    // A device-bound session needs a `VerifiedDeviceBundle`: a `PublicBundle`
    // (generated here, or read from bytes) carries no device key that a
    // verified `DeviceList` made active, so it cannot start one (ADR 0014
    // section 2.6, PS-310 review finding 1).
    fn start(
        own: &IdentityPrivateKey,
        own_keys: &AccountKeys,
        own_device: DeviceId,
        remote: &RemoteDevice,
        bundle: &PublicBundle,
        clock: Arc<dyn Clock>,
    ) {
        let _ = Session::initiate_to_device_with_registration_id(
            own,
            own_keys,
            own_device,
            RegistrationId::generate(),
            remote,
            bundle,
            None,
            clock,
        );
    }
    let _ = start;
}
