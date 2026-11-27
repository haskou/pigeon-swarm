// SPDX-License-Identifier: AGPL-3.0-only
//! Spec §3.2: the registration id is a per-device value, created once and
//! reused by every bundle and every session of the device. Real libsignal
//! bundles and sessions; the id is read back from the bytes libsignal built,
//! not from the values passed in.

use libsignal_protocol::CiphertextMessage;

use super::*;
use crate::clock::tests::clock_at_millis;
use crate::device_auth::DeviceAuthKey;
use crate::device_bundle::{VerifiedDeviceBundle, sign_device_bundle};
use crate::identity_records::RecordSigner;
use crate::identity_records::device_list::{DeviceSet, VerifiedDeviceList};
use crate::prekeys::{
    generate_prekeys_with_registration_id, generate_static_prekeys_with_registration_id,
};
use crate::seed::Seed;
use crate::test_directory::DevicePeer;

struct Account {
    identity: IdentityPrivateKey,
    identity_pq: crate::identity_pq::IdentityPqKey,
}

impl Account {
    fn keys(&self) -> crate::identity_records::AccountKeys {
        RecordSigner::new(&self.identity, &self.identity_pq)
            .expect("signer")
            .keys()
            .clone()
    }
}

fn account(seed: &[u8; 64]) -> Account {
    let seed = Seed::from_provisioning(seed).expect("canonical test seed");
    Account {
        identity: seed.identity().expect("identity"),
        identity_pq: seed.identity_pq().expect("pq identity"),
    }
}

fn device(id: u8) -> DeviceId {
    DeviceId::new(id).expect("valid id")
}

fn clock() -> Arc<dyn Clock> {
    Arc::new(clock_at_millis(1_700_000_000_000))
}

fn registration_id(value: u32) -> RegistrationId {
    RegistrationId::new(value).expect("valid registration id")
}

/// The registration id inside the session-starting message `session`, which
/// `sender` started, sends.
fn announced_registration_id(session: &mut Session, sender: &DevicePeer) -> u32 {
    let first = sender.seal_first(session, b"hello");
    match framing::unframe(&first).expect("frames") {
        CiphertextMessage::PreKeySignalMessage(message) => message.registration_id(),
        _ => panic!("the first message of a session is a session-starting message"),
    }
}

#[test]
fn every_bundle_of_a_device_carries_the_registration_id_it_was_given() {
    let bob = account(b"iiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiii");
    let bob_registration_id = registration_id(4242);
    for _ in 0..3 {
        let (public, private) = generate_static_prekeys_with_registration_id(
            &bob.identity,
            device(2),
            bob_registration_id,
            clock().as_ref(),
        )
        .expect("prekeys");
        assert_eq!(public.bundle.registration_id().expect("id"), 4242);
        assert_eq!(private.registration_id, 4242);
    }
    let (with_one_time, private) = generate_prekeys_with_registration_id(
        &bob.identity,
        device(2),
        bob_registration_id,
        clock().as_ref(),
    )
    .expect("prekeys");
    assert_eq!(with_one_time.bundle.registration_id().expect("id"), 4242);
    assert_eq!(private.registration_id, 4242);
}

#[test]
fn the_signed_device_bundle_carries_the_same_registration_id() {
    let bob = account(b"jjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjj");
    let device_key = DeviceAuthKey::generate_for_tests().expect("key");
    let (public, _) = generate_static_prekeys_with_registration_id(
        &bob.identity,
        device(2),
        registration_id(77),
        clock().as_ref(),
    )
    .expect("prekeys");
    let wire = sign_device_bundle(&device_key, &bob.keys(), 1, &public).expect("signed");
    assert_eq!(wire.registration_id, 77);
}

#[test]
fn every_session_a_device_starts_announces_its_registration_id() {
    let alice = DevicePeer::of(
        b"kkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkk",
        1,
    );
    let bob = DevicePeer::of(
        b"llllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllll",
        1,
    );
    let carol = DevicePeer::of(
        b"mmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmm",
        1,
    );
    let alice_registration_id = registration_id(1234);
    for peer in [&bob, &carol] {
        let (public, _) = generate_static_prekeys_with_registration_id(
            &peer.account.identity,
            device(1),
            RegistrationId::generate(),
            clock().as_ref(),
        )
        .expect("prekeys");
        let mut session = alice.initiate_to(alice_registration_id, peer, &public, None, clock());
        assert_eq!(announced_registration_id(&mut session, &alice), 1234);
    }
}

#[test]
fn a_device_bound_session_announces_the_registration_id_too() {
    let alice = DevicePeer::of(
        b"nnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnn",
        1,
    );
    let bob = account(b"oooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooo");
    let bob_key = DeviceAuthKey::generate_for_tests().expect("key");
    let mut devices = DeviceSet::new();
    devices
        .add(device(2), bob_key.public_key().expect("public"))
        .expect("free id");
    let signer = RecordSigner::new(&bob.identity, &bob.identity_pq).expect("signer");
    let list_bytes = signer.device_list(1, &devices, &[]).expect("signed");
    let list = VerifiedDeviceList::verify(&list_bytes, signer.keys(), None).expect("verifies");
    let bob_device = list.active_device(device(2)).expect("active");
    let (public, _) = generate_static_prekeys_with_registration_id(
        &bob.identity,
        device(2),
        RegistrationId::generate(),
        clock().as_ref(),
    )
    .expect("prekeys");
    let wire = sign_device_bundle(&bob_key, signer.keys(), 1, &public).expect("signed");
    let verified =
        VerifiedDeviceBundle::verify(&wire, signer.keys(), &bob_device).expect("verifies");

    let mut session = Session::initiate_to_device_with_registration_id(
        &alice.account.identity,
        alice.keys(),
        device(1),
        registration_id(9001),
        &bob_device,
        &verified,
        None,
        clock(),
    )
    .expect("initiate");
    assert_eq!(announced_registration_id(&mut session, &alice), 9001);
}
