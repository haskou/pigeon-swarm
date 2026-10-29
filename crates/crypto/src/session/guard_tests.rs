// SPDX-License-Identifier: AGPL-3.0-only
//! The plain `encrypt` and `decrypt` cannot bypass CB1 (ADR 0011 section 2.6,
//! I1 and V5; card PS-482): a device-bound session refuses to seal a
//! session-starting state without the binding and refuses to open a
//! `PreKeySignalMessage` without `bind`, and a refusal changes nothing. The
//! account-only forms, which have no device key, keep working until the removal
//! slice. Real libsignal sessions, real keys; no doubles.

use super::*;
use crate::prekeys::generate_prekeys_with_registration_id;
use crate::session::fixture::{Party, SEED_A, SEED_B, clock, receive_first};

fn alice_and_bob() -> (Party, Party) {
    (Party::of(SEED_A, 1), Party::of(SEED_B, 2))
}

#[test]
fn encrypt_refuses_a_session_starting_state_of_a_device_bound_session() {
    let (alice, bob) = alice_and_bob();
    let published = bob.publish();
    let mut at_alice = alice.initiate(&bob, &published, clock());

    assert_eq!(
        at_alice.encrypt(b"no binding").err(),
        Some(CryptoError::BindingRequired)
    );
    // The refusal changed nothing: the state still seals with its binding, and
    // that message opens.
    let first = alice.send_first(&mut at_alice, b"with binding");
    let bound = receive_first(&bob, &published.private, &alice, &Vec::new(), &first).unwrap();
    assert_eq!(&bound.plaintext[64..], b"with binding");
}

#[test]
fn encrypt_works_again_once_the_state_decrypted_a_reply() {
    let (alice, bob) = alice_and_bob();
    let published = bob.publish();
    let mut at_alice = alice.initiate(&bob, &published, clock());
    let first = alice.send_first(&mut at_alice, b"hello");
    let mut at_bob = receive_first(&bob, &published.private, &alice, &Vec::new(), &first)
        .unwrap()
        .session;
    // The responder's state was started by the peer: it is never
    // session-starting here, so its replies seal with the plain call.
    let reply = at_bob.encrypt(b"hi").unwrap();
    assert_eq!(&**at_alice.decrypt(&reply).unwrap(), b"hi");

    let next = at_alice.encrypt(b"after the reply").unwrap();
    assert_eq!(&**at_bob.decrypt(&next).unwrap(), b"after the reply");
}

#[test]
fn decrypt_refuses_a_prekey_message_on_a_bound_session_and_changes_nothing() {
    let (alice, bob) = alice_and_bob();
    let published = bob.publish();
    let mut at_alice = alice.initiate(&bob, &published, clock());
    let first = alice.send_first(&mut at_alice, b"one");
    let second = alice.send_first(&mut at_alice, b"two");
    let mut at_bob = receive_first(&bob, &published.private, &alice, &Vec::new(), &first)
        .unwrap()
        .session;

    // Message two is still a `PreKeySignalMessage`: it needs its own bind.
    assert_eq!(
        at_bob.decrypt(&second).err(),
        Some(CryptoError::BindingRequired)
    );
    // The refusal left the session working, and the message opens the way it
    // must, through `bind` over the held session.
    let held = vec![at_bob];
    let bound = receive_first(&bob, &published.private, &alice, &held, &second).unwrap();
    assert_eq!(&bound.plaintext[64..], b"two");
}

#[test]
fn decrypt_refuses_a_prekey_message_on_a_session_accepted_from_a_device() {
    let (alice, bob) = alice_and_bob();
    let published = bob.publish();
    let mut at_alice = alice.initiate(&bob, &published, clock());
    let first = alice.send_first(&mut at_alice, b"hello");
    let mut accepted =
        Session::accept_from_device(&bob.identity, &published.private, &alice.contact, clock())
            .unwrap();

    assert_eq!(
        accepted.decrypt(&first).err(),
        Some(CryptoError::BindingRequired)
    );
}

#[test]
fn the_account_only_forms_keep_sealing_and_opening_first_messages() {
    let alice = Party::of(SEED_A, 1);
    let bob = Party::of(SEED_B, 2);
    let bob_account = AccountId::of(&bob.identity.public_key().unwrap());
    let (bundle, private) = generate_prekeys_with_registration_id(
        &bob.identity,
        bob.device_id,
        RegistrationId::generate(),
        clock().as_ref(),
    )
    .unwrap();
    let mut at_alice = Session::initiate_with_registration_id(
        &alice.identity,
        alice.device_id,
        RegistrationId::generate(),
        &bob_account,
        &bundle,
        clock(),
    )
    .unwrap();
    let mut at_bob = Session::accept(
        &bob.identity,
        &private,
        alice.contact.account_id(),
        alice.device_id,
        clock(),
    )
    .unwrap();

    let first = at_alice.encrypt(b"legacy first message").unwrap();
    assert_eq!(&**at_bob.decrypt(&first).unwrap(), b"legacy first message");
    let reply = at_bob.encrypt(b"legacy reply").unwrap();
    assert_eq!(&**at_alice.decrypt(&reply).unwrap(), b"legacy reply");
}

#[test]
fn only_the_open_that_starts_a_state_spends_the_one_time_prekey() {
    let (alice, bob) = alice_and_bob();
    let published = bob.publish();
    let named = published.private.one_time_prekey_ids()[0];
    let mut at_alice = alice.initiate(&bob, &published, clock());
    let first = alice.send_first(&mut at_alice, b"one");
    let second = alice.send_first(&mut at_alice, b"two");

    let fresh = receive_first(&bob, &published.private, &alice, &Vec::new(), &first).unwrap();
    assert_eq!(fresh.spent_one_time_prekey_id, Some(named));

    // Message two still names the same prekey on the wire, but the held record
    // already has the state: nothing was spent, whatever the wrapper says.
    let held = vec![fresh.session];
    let continuing = receive_first(&bob, &published.private, &alice, &held, &second).unwrap();
    assert_eq!(continuing.spent_one_time_prekey_id, None);
}

/// What each constructor gives, side by side: a session that started here seals
/// its first message with `encrypt`, a session that accepts one opens it with
/// `decrypt`. The two account-only constructors are the only ones for which that
/// works; for every device-bound session it is refused.
#[test]
fn the_account_only_constructors_are_the_only_way_around_the_guard() {
    let (alice, bob) = alice_and_bob();
    let published = bob.publish();
    let bob_account = AccountId::of(&bob.identity.public_key().unwrap());
    let (bundle, private) = generate_prekeys_with_registration_id(
        &bob.identity,
        bob.device_id,
        RegistrationId::generate(),
        clock().as_ref(),
    )
    .unwrap();

    // Initiators: only `initiate_with_registration_id` may seal without binding.
    let mut account_only_initiator = Session::initiate_with_registration_id(
        &alice.identity,
        alice.device_id,
        RegistrationId::generate(),
        &bob_account,
        &bundle,
        clock(),
    )
    .unwrap();
    let mut device_bound_initiator = alice.initiate(&bob, &published, clock());
    assert!(account_only_initiator.encrypt(b"x").is_ok());
    assert_eq!(
        device_bound_initiator.encrypt(b"x").err(),
        Some(CryptoError::BindingRequired)
    );

    // Responders: only `accept` may open a session-starting message unbound.
    let first_for_account_only = account_only_initiator.encrypt(b"y").unwrap();
    let first_for_device_bound = alice.send_first(&mut device_bound_initiator, b"y");
    let mut account_only_responder = Session::accept(
        &bob.identity,
        &private,
        alice.contact.account_id(),
        alice.device_id,
        clock(),
    )
    .unwrap();
    let mut accepted_from_device =
        Session::accept_from_device(&bob.identity, &published.private, &alice.contact, clock())
            .unwrap();
    let mut bound = receive_first(
        &bob,
        &published.private,
        &alice,
        &Vec::new(),
        &first_for_device_bound,
    )
    .unwrap()
    .session;
    assert!(
        account_only_responder
            .decrypt(&first_for_account_only)
            .is_ok()
    );
    for refused in [&mut accepted_from_device, &mut bound] {
        assert_eq!(
            refused.decrypt(&first_for_device_bound).err(),
            Some(CryptoError::BindingRequired)
        );
    }
}

/// ADR 0011 section 2.6, V5 (PS-758): the addressing form is a private field of
/// the session store, so code that holds two sessions can only move a store with
/// its form. Swapping the stores of a device-bound and an account-only session
/// leaves each store with its own form: nothing seals unbound.
#[test]
fn swapping_the_session_stores_moves_the_exemption_with_its_store() {
    let (alice, bob) = alice_and_bob();
    let published = bob.publish();
    let bob_account = AccountId::of(&bob.identity.public_key().unwrap());
    let (bundle, _private) = generate_prekeys_with_registration_id(
        &bob.identity,
        bob.device_id,
        RegistrationId::generate(),
        clock().as_ref(),
    )
    .unwrap();
    let mut account_only = Session::initiate_with_registration_id(
        &alice.identity,
        alice.device_id,
        RegistrationId::generate(),
        &bob_account,
        &bundle,
        clock(),
    )
    .unwrap();
    let mut device_bound = alice.initiate(&bob, &published, clock());

    // Only the stores swap: each session now looks up its own address in a
    // store that holds the other's record, so neither seals anything.
    std::mem::swap(&mut account_only.sessions, &mut device_bound.sessions);
    assert!(account_only.encrypt(b"x").is_err());
    assert!(device_bound.encrypt(b"x").is_err());

    // The stores and the remote addresses swap: the sessions trade places, and
    // the device-bound state still refuses its unbound start.
    std::mem::swap(&mut account_only.remote, &mut device_bound.remote);
    assert_eq!(
        account_only.encrypt(b"x").err(),
        Some(CryptoError::BindingRequired)
    );
    assert!(device_bound.encrypt(b"x").is_ok());
}
