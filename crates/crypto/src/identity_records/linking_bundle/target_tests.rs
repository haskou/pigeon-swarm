// SPDX-License-Identifier: AGPL-3.0-only
//! The verified linking target (ADR 0025 §2.8.1): built from the witness, and
//! usable to start a real libsignal session.

use std::sync::Arc;

use super::tests::{CREATED_AT_MS, identity, signed};
use crate::clock::tests::clock_at_millis;
use crate::device::DeviceId;
use crate::identity_records::linking_bundle::target::VerifiedLinkingTarget;
use crate::registration_id::RegistrationId;
use crate::seed::Seed;
use crate::session::Session;

#[test]
fn the_target_carries_the_account_of_the_bundle() {
    let identity = identity();
    let target = VerifiedLinkingTarget::from_verified_bundle(&signed(&identity)).expect("target");
    assert_eq!(target.account_id(), &identity.account_id());
}

#[test]
fn the_target_carries_the_constant_device_id() {
    let target = VerifiedLinkingTarget::from_verified_bundle(&signed(&identity())).expect("target");
    assert_eq!(target.device_id().get(), 1);
}

#[test]
fn the_target_carries_the_temporary_device_key() {
    let identity = identity();
    let target = VerifiedLinkingTarget::from_verified_bundle(&signed(&identity)).expect("target");
    assert_eq!(target.device_key(), identity.device_auth_public_key());
}

#[test]
fn the_prekey_bundle_has_no_one_time_prekey_and_the_temporary_identity() {
    let identity = identity();
    let target = VerifiedLinkingTarget::from_verified_bundle(&signed(&identity)).expect("target");
    let public_bundle = target.public_bundle();
    assert!(!public_bundle.has_one_time_prekey());
    assert_eq!(public_bundle.identity_key(), identity.identity_public_key());
    assert_eq!(public_bundle.device_id().get(), 1);
    assert_eq!(
        public_bundle.device_key(),
        Some(identity.device_auth_public_key())
    );
}

#[test]
fn libsignal_starts_a_session_from_the_targets_bundle() {
    // Real PQXDH: libsignal verifies both prekey signatures under the
    // temporary identity key and encapsulates to the Kyber prekey.
    let temporary = identity();
    let target = VerifiedLinkingTarget::from_verified_bundle(&signed(&temporary)).expect("target");
    let own = Seed::from_provisioning(
        b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01",
    )
    .expect("seed")
    .identity()
    .expect("identity");
    let mut session = Session::initiate_with_registration_id(
        &own,
        DeviceId::new(1).expect("device"),
        RegistrationId::generate(),
        target.account_id(),
        target.public_bundle(),
        Arc::new(clock_at_millis(CREATED_AT_MS)),
    )
    .expect("a session");
    let first = session.encrypt(b"provisioning").expect("first message");
    assert!(crate::session::starts_session(&first).expect("readable"));
}
