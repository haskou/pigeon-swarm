// SPDX-License-Identifier: AGPL-3.0-only
//! Decision S2 (ADR 0011 section 2.6): a session opened with the revoked holder
//! of a device id is never used for the new holder of that id. Since PS-310 the
//! device-bound constructor takes a `VerifiedDeviceBundle` (ADR 0014 section
//! 2.6), so a bundle that nobody tied to the active holder cannot start one.
//! Real libsignal sessions, real keys, real signed device lists and bundles; no
//! doubles.

use crate::registration_id::RegistrationId;
use libsignal_protocol::{SessionStore, SignalProtocolError};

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
use crate::test_directory::SeenSet;

struct Account {
    identity: IdentityPrivateKey,
    identity_pq: crate::identity_pq::IdentityPqKey,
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

fn new_device_key() -> DeviceAuthKey {
    DeviceAuthKey::generate_for_tests().expect("key")
}

fn clock() -> Arc<dyn Clock> {
    Arc::new(clock_at_millis(1_700_000_000_000))
}

/// Bob's `DeviceList` signed and verified: the way a contact learns a peer.
fn verified_list(bob: &Account, version: u64, devices: &DeviceSet) -> VerifiedDeviceList {
    let signer = RecordSigner::new(&bob.identity, &bob.identity_pq).expect("signer");
    let bytes = signer.device_list(version, devices).expect("signed");
    VerifiedDeviceList::verify(&bytes, signer.keys(), None).expect("verifies")
}

/// The first message of `session`, started by the device that holds
/// `device_key` in `own_devices`: the CB1 binding then `payload`. A plain
/// `Session::encrypt` refuses a session-starting state.
fn seal_first(
    session: &mut Session,
    device_key: &DeviceAuthKey,
    own_devices: &VerifiedDeviceList,
    payload: &[u8],
) -> Vec<u8> {
    let pending = session
        .session_binding(device_key, own_devices)
        .expect("binding");
    let mut frame = pending.binding().as_bytes().to_vec();
    frame.extend_from_slice(payload);
    pending.seal(&frame).expect("seal")
}

/// The receiver `owner`, whose device holds `device_key` and `prekeys`, opens
/// and binds a first message from `initiator`.
fn open_first(
    owner: &Account,
    device_key: &DeviceAuthKey,
    prekeys: &PrivatePrekeys,
    initiator: &RemoteDevice,
    held: &Vec<Session>,
    ciphertext: &[u8],
) -> Result<first_message::BoundFirstMessage, binding::BindingError> {
    let seen = SeenSet::default();
    let unbound = first_message::UnboundFirstMessage::open(
        first_message::ReceiverDevice::new(
            &owner.identity,
            device_key.public_key().expect("public"),
            prekeys,
            &seen,
        ),
        &first_message::ProvisionalSender::held(initiator),
        held as &dyn first_message::HeldSessions,
        ciphertext,
        clock(),
    )?;
    let binding = binding::SessionBinding::from_bytes(&unbound.untrusted_plaintext()[..64])?;
    unbound.bind(initiator, &binding)
}

/// A set with `keys` added under their ids.
fn set_of(keys: &[(u8, &DeviceAuthKey)]) -> DeviceSet {
    let mut set = DeviceSet::new();
    for (id, key) in keys {
        set.add(device(*id), key.public_key().expect("public"))
            .expect("free id");
    }
    set
}

/// What the device `holder` of Bob publishes, as a client that fetched it sees
/// it: the static bundle signed by `device_key` and verified for `holder`, and
/// the private prekeys Bob keeps.
fn verified_bundle(
    bob: &Account,
    device_key: &DeviceAuthKey,
    holder: &RemoteDevice,
) -> (VerifiedDeviceBundle, PrivatePrekeys) {
    let (public, private) = generate_static_prekeys_with_registration_id(
        &bob.identity,
        holder.device_id(),
        RegistrationId::generate(),
        clock().as_ref(),
    )
    .expect("prekeys");
    let wire_bundle = sign_device_bundle(device_key, 1, &public).expect("signed bundle");
    let signer = RecordSigner::new(&bob.identity, &bob.identity_pq).expect("signer");
    let verified =
        VerifiedDeviceBundle::verify(&wire_bundle, signer.keys(), holder).expect("verifies");
    (verified, private)
}

/// Alice holds a session with Bob's device 2 under its first key. Bob then
/// revokes that key and gives id 2 to a new device. Alice looks the new holder
/// up in her session store: nothing is found, so libsignal refuses to encrypt
/// and she must start a new session from the new device's bundle; the old
/// ratchet (which the revoked device can read) is never used for it.
#[test]
fn a_session_with_the_revoked_holder_of_an_id_is_never_used_for_the_new_holder() {
    let alice = account(b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    let bob = account(b"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
    let (old_key, new_key) = (new_device_key(), new_device_key());

    let before = set_of(&[(2, &old_key)]);
    let old_holder = verified_list(&bob, 1, &before)
        .active_device(device(2))
        .expect("active");
    let (bundle, _private) = verified_bundle(&bob, &old_key, &old_holder);
    let mut session = Session::initiate_to_device_with_registration_id(
        &alice.identity,
        device(1),
        RegistrationId::generate(),
        &old_holder,
        &bundle,
        None,
        clock(),
    )
    .expect("initiate");

    let mut after = before.clone();
    after
        .revoke(&old_key.public_key().expect("public"))
        .expect("listed");
    after
        .add(device(2), new_key.public_key().expect("public"))
        .expect("id free again");
    let new_holder = verified_list(&bob, 2, &after)
        .active_device(device(2))
        .expect("active");
    assert_eq!(new_holder.device_id(), old_holder.device_id());
    assert_ne!(new_holder.key(), old_holder.key());

    let new_address = device_address(
        new_holder.account_id(),
        new_holder.key(),
        new_holder.device_id(),
    )
    .expect("address");
    assert_ne!(new_address, session.remote);
    let found = run_ready(session.sessions.load_session(&new_address))
        .expect("ready")
        .expect("store works");
    assert!(found.is_none(), "the old session must not be found");
    let refused = run_ready(message_encrypt(
        b"to the new device",
        &new_address,
        &session.local,
        &mut session.sessions,
        &mut session.identity,
        session.clock.now(),
        &mut AbortingRng,
    ))
    .expect("ready");
    assert!(matches!(
        refused,
        Err(SignalProtocolError::SessionNotFound(_))
    ));
}

/// Negative control, kept under its name (ADR 0011 section 2.6 cites it): with
/// the account-only address (what libsignal alone gives, reached here through
/// the crate-private `initiate_at`), the new holder of id 2 has the old
/// holder's address, and the old session is found and used.
#[test]
fn with_account_only_addresses_the_new_holder_would_get_the_old_session() {
    let alice = account(b"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc");
    let bob = account(b"dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd");
    let bob_account = AccountId::of(&bob.identity.public_key().expect("public"));
    let (bundle, _private) = generate_prekeys_with_registration_id(
        &bob.identity,
        device(2),
        RegistrationId::generate(),
        clock().as_ref(),
    )
    .expect("bundle");
    let new_holder_address = protocol_address(&bob_account, device(2)).expect("address");
    // The only way left to name a device by account and device id alone: the
    // crate-private handshake step, which no public constructor reaches.
    let mut session = Session::initiate_at(
        &alice.identity,
        device(1),
        RegistrationId::generate(),
        &bob_account,
        new_holder_address.clone(),
        &bundle,
        clock(),
    )
    .expect("initiate");
    assert_eq!(new_holder_address, session.remote);
    let found = run_ready(session.sessions.load_session(&new_holder_address))
        .expect("ready")
        .expect("store works");
    assert!(found.is_some());
    let used = run_ready(message_encrypt(
        b"meant for the new device",
        &new_holder_address,
        &session.local,
        &mut session.sessions,
        &mut session.identity,
        session.clock.now(),
        &mut AbortingRng,
    ))
    .expect("ready");
    assert!(used.is_ok(), "the account-only form reuses the old ratchet");
}

#[test]
fn a_bundle_verified_for_another_device_id_is_refused() {
    let alice = account(b"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee");
    let bob = account(b"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
    let (key_2, key_3) = (new_device_key(), new_device_key());
    let list = verified_list(&bob, 1, &set_of(&[(2, &key_2), (3, &key_3)]));
    let holder_2 = list.active_device(device(2)).expect("active");
    let holder_3 = list.active_device(device(3)).expect("active");
    let (bundle_of_device_3, _private) = verified_bundle(&bob, &key_3, &holder_3);
    assert!(matches!(
        Session::initiate_to_device_with_registration_id(
            &alice.identity,
            device(1),
            RegistrationId::generate(),
            &holder_2,
            &bundle_of_device_3,
            None,
            clock()
        ),
        Err(CryptoError::InvalidBundle)
    ));
}

/// Finding 1 of the PS-310 review: a bundle verified for the revoked holder
/// of an id is refused for the holder the current list names, even though the
/// identity key that signed its prekeys is the same.
#[test]
fn a_bundle_verified_for_the_revoked_holder_is_refused_for_the_new_holder() {
    let alice = account(b"iiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiii");
    let bob = account(b"jjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjjj");
    let (old_key, new_key) = (new_device_key(), new_device_key());
    let before = set_of(&[(2, &old_key)]);
    let old_holder = verified_list(&bob, 1, &before)
        .active_device(device(2))
        .expect("active");
    let (stale_bundle, _private) = verified_bundle(&bob, &old_key, &old_holder);

    let mut after = before.clone();
    after
        .revoke(&old_key.public_key().expect("public"))
        .expect("listed");
    after
        .add(device(2), new_key.public_key().expect("public"))
        .expect("id free again");
    let new_holder = verified_list(&bob, 2, &after)
        .active_device(device(2))
        .expect("active");
    assert!(matches!(
        Session::initiate_to_device_with_registration_id(
            &alice.identity,
            device(1),
            RegistrationId::generate(),
            &new_holder,
            &stale_bundle,
            None,
            clock()
        ),
        Err(CryptoError::InvalidBundle)
    ));
}

/// Both sides of a device-bound session talk, in both directions.
#[test]
fn a_device_bound_session_exchanges_messages_both_ways() {
    let alice = account(b"gggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggg");
    let bob = account(b"hhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhh");
    let (bob_key, alice_key) = (new_device_key(), new_device_key());
    let bob_device = verified_list(&bob, 1, &set_of(&[(2, &bob_key)]))
        .active_device(device(2))
        .expect("active");
    let alice_list = verified_list(&alice, 1, &set_of(&[(1, &alice_key)]));
    let alice_device = alice_list.active_device(device(1)).expect("active");

    let (bundle, private) = verified_bundle(&bob, &bob_key, &bob_device);
    let mut alice_side = Session::initiate_to_device_with_registration_id(
        &alice.identity,
        device(1),
        RegistrationId::generate(),
        &bob_device,
        &bundle,
        None,
        clock(),
    )
    .expect("initiate");
    let first = seal_first(&mut alice_side, &alice_key, &alice_list, b"hello");
    let bound = open_first(&bob, &bob_key, &private, &alice_device, &Vec::new(), &first)
        .expect("opens and binds");
    assert_eq!(&bound.plaintext[64..], b"hello");
    let mut bob_side = bound.session;
    let reply = bob_side.encrypt(b"hi").expect("encrypt");
    assert_eq!(&**alice_side.decrypt(&reply).expect("decrypt"), b"hi");
}

/// Card PS-163: `accept_from_device` borrows the held prekeys, so a first
/// message that does not open leaves them able to open the real one.
#[test]
fn a_device_bound_accept_keeps_the_held_set_after_first_messages_that_do_not_open() {
    let alice = account(b"gggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggg");
    let bob = account(b"hhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhh");
    let (bob_key, alice_key) = (new_device_key(), new_device_key());
    let bob_device = verified_list(&bob, 1, &set_of(&[(2, &bob_key)]))
        .active_device(device(2))
        .expect("active");
    let alice_list = verified_list(&alice, 1, &set_of(&[(1, &alice_key)]));
    let alice_device = alice_list.active_device(device(1)).expect("active");
    let (bundle, private) = verified_bundle(&bob, &bob_key, &bob_device);
    let mut alice_side = Session::initiate_to_device_with_registration_id(
        &alice.identity,
        device(1),
        RegistrationId::generate(),
        &bob_device,
        &bundle,
        None,
        clock(),
    )
    .expect("initiate");
    let first = seal_first(&mut alice_side, &alice_key, &alice_list, b"hello");
    let ids_before = private.one_time_prekey_ids();
    let open = |ciphertext: &[u8]| {
        open_first(
            &bob,
            &bob_key,
            &private,
            &alice_device,
            &Vec::new(),
            ciphertext,
        )
    };
    let mut flipped = first.clone();
    flipped[first.len() / 2] ^= 0x01;
    let mut mac_flipped = first.clone();
    mac_flipped[first.len() - 1] ^= 0x01;
    let attempts = [
        first[..first.len() / 2].to_vec(),
        flipped,
        mac_flipped,
        vec![3_u8; 64],
    ];

    for attempt in &attempts {
        assert!(open(attempt).is_err());
        assert_eq!(private.one_time_prekey_ids(), ids_before);
    }

    assert_eq!(&open(&first).expect("opens").plaintext[64..], b"hello");
}
