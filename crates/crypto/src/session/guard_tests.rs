// SPDX-License-Identifier: AGPL-3.0-only
//! The plain `encrypt` and `decrypt` cannot bypass CB1 (ADR 0011 section 2.6,
//! I1 and V5; card PS-482): a device-bound session refuses to seal a
//! session-starting state without the binding and refuses to open a
//! `PreKeySignalMessage` without `bind`, and a refusal changes nothing. Every
//! session is device-bound: the account-only constructors that were exempt are
//! gone (card PS-438). Real libsignal sessions, real keys; no doubles.

use super::*;
use crate::session::fixture::{Party, SEED_A, SEED_B, clock, receive_first, record_bytes};

fn alice_and_bob() -> (Party, Party) {
    (Party::of(SEED_A, 1), Party::of(SEED_B, 2))
}

#[test]
fn encrypt_refuses_a_session_starting_state_of_a_device_bound_session() {
    let (alice, bob) = alice_and_bob();
    let published = bob.publish();
    let mut at_alice = alice.initiate(&bob, &published, clock());

    let before = record_bytes(&at_alice);
    assert_eq!(
        at_alice.encrypt(b"no binding").err(),
        Some(CryptoError::BindingRequired)
    );
    // The refusal changed nothing: the record is byte for byte the one it was,
    // the state still seals with its binding, and that message opens.
    assert_eq!(record_bytes(&at_alice), before);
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
    let before = record_bytes(&at_bob);
    assert_eq!(
        at_bob.decrypt(&second).err(),
        Some(CryptoError::BindingRequired)
    );
    assert_eq!(
        record_bytes(&at_bob),
        before,
        "the refused decrypt changed the record"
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
    let mut accepted = Session::accept_from_device(
        &bob.identity,
        &bob.keys,
        &published.private,
        &alice.peer(),
        clock(),
    )
    .unwrap();

    assert_eq!(
        accepted.decrypt(&first).err(),
        Some(CryptoError::BindingRequired)
    );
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
