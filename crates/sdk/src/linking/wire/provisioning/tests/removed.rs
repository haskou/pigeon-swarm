// SPDX-License-Identifier: AGPL-3.0-only
//! The seal of a provisioning is refused for a removed device, whatever the
//! linking checked before (ADR 0027 section 2.4).

use pigeon_crypto::{device::DeviceId, identity_records::device_list::DeviceSet};

use super::*;
use crate::{identity::AccountCreation, profile::Profile};

/// The profile keeps the first records of the account with its own key listed,
/// then observes a list of the account that revokes that key and lists a second
/// device.
fn remove(existing: &Existing, profile: &Profile) {
    let account_id = existing.account.account_id().expect("account id");
    let own_key = profile.signer().public_key().expect("own key");
    let mut devices = DeviceSet::new();
    devices
        .add(profile.device_id().to_crypto(), own_key)
        .expect("own key listed");
    profile
        .keep_created_records(
            &account_id,
            &existing.identity_doc,
            &existing.signed_list(1, &devices),
            &AccountCreation::for_tests(),
        )
        .expect("first records kept");
    devices
        .add(
            DeviceId::new(2).expect("device id"),
            pigeon_crypto::mothers::device_auth_public_key(),
        )
        .expect("sibling listed");
    devices.revoke(&own_key).expect("own key revoked");
    profile
        .observe_received_own_list(
            &account_id,
            existing.doc.keys(),
            &existing.signed_list(2, &devices),
        )
        .expect("removing list observed");
    assert!(profile.refuse_sending_when_removed().is_err());
}

/// The bind is signed at the seal, so the refusal is there, with no refusal of
/// the linking before it. The same call before the removal seals.
#[test]
fn linking_bind_signs_nothing_for_a_removed_device() {
    let (clock, existing, new) = devices();
    let profile = existing.profile();
    let seal = || {
        seal_provisioning(
            &existing.own(),
            profile,
            &new.target(),
            &NONCE,
            Vec::new(),
            Vec::new(),
            clock.clone(),
        )
        .err()
    };
    assert_eq!(seal(), None, "a listed device seals");

    remove(&existing, profile);

    assert_eq!(seal(), Some(SendError::OwnDeviceRemoved));
}
