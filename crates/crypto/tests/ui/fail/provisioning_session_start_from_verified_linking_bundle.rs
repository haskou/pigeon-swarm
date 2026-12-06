// SPDX-License-Identifier: AGPL-3.0-only
use std::sync::Arc;

use pigeon_crypto::clock::Clock;
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::identity::IdentityPrivateKey;
use pigeon_crypto::identity_records::AccountKeys;
use pigeon_crypto::identity_records::linking_bundle::verified::VerifiedLinkingBundle;
use pigeon_crypto::registration_id::RegistrationId;
use pigeon_crypto::session::linking::initiator::ProvisioningSession;

fn main() {
    // ADR 0025 section 2.8.1: the provisioning session starts from a
    // `VerifiedLinkingTarget` only, built from a bundle whose three signature
    // checks passed; no other value names the temporary device.
    fn start(
        own: &IdentityPrivateKey,
        own_keys: &AccountKeys,
        remote: &VerifiedLinkingBundle,
        clock: Arc<dyn Clock>,
    ) {
        let _ = ProvisioningSession::start(
            own,
            own_keys,
            DeviceId::new(1).expect("device id"),
            RegistrationId::generate(),
            remote,
            clock,
        );
    }
    let _ = start;
}
