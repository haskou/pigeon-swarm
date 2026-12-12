// SPDX-License-Identifier: AGPL-3.0-only
//! Decrypt-then-bind on real libsignal sessions (ADR 0011 section 2.6, decrypt-then-bind list, steps 3
//! to 5 and the tests the implementing cards must have): what `open` and `bind`
//! change, what they refuse, and that every refusal leaves the held sessions
//! and prekeys as they were.

use super::*;
use crate::mothers;
use crate::prekeys::generate_prekeys_with_registration_id;
use crate::registration_id::RegistrationId;
use crate::safety_number::SafetyNumber;
use crate::seed::Seed;
use crate::session::fixture::{
    Party, SEED_A, SEED_B, SEED_C, binding_of, clock, receive_first, record_bytes, text_of,
};
use crate::session::provenance::SessionProvenance;
use pigeon_keys::test_support::with_group_order_added;

/// The framing tag of a `SignalMessage` (`framing.rs`).
const TAG_SIGNAL_MESSAGE: u8 = 2;

fn alice_and_bob() -> (Party, Party) {
    (Party::of(SEED_A, 1), Party::of(SEED_B, 2))
}

fn open_from<'a>(
    receiver: &'a Party,
    private: &'a PrivatePrekeys,
    sender: &ProvisionalSender,
    held: &'a Vec<Session>,
    ciphertext: &[u8],
) -> Result<UnboundFirstMessage<'a>, CryptoError> {
    UnboundFirstMessage::open(
        receiver.receiver(private),
        sender,
        held,
        ciphertext,
        clock(),
    )
}

// The reply and what a bound message hands out.

#[test]
fn a_bound_first_message_lets_the_responder_reply_on_the_same_session() {
    let (alice, bob) = alice_and_bob();
    let published = bob.publish();
    let mut at_alice = alice.initiate(&bob, &published, clock());
    let first = alice.send_first(&mut at_alice, b"hello bob");

    let bound = receive_first(&bob, &published.private, &alice, &Vec::new(), &first).unwrap();
    assert_eq!(&bound.plaintext[64..], b"hello bob");
    assert_eq!(
        bound.spent_one_time_prekey_id,
        Some(published.private.one_time_prekey_ids()[0])
    );

    let mut at_bob = bound.session;
    let reply = at_bob.encrypt(b"hi alice").unwrap();
    assert_eq!(&**at_alice.decrypt(&reply).unwrap(), b"hi alice");
    let next = at_alice.encrypt(b"second").unwrap();
    assert_eq!(
        next[0], TAG_SIGNAL_MESSAGE,
        "the reply ended the session-starting messages"
    );
    assert_eq!(&**at_bob.decrypt(&next).unwrap(), b"second");
}

#[test]
fn the_unbound_message_lends_the_plaintext_that_bind_releases() {
    let (alice, bob) = alice_and_bob();
    let published = bob.publish();
    let mut at_alice = alice.initiate(&bob, &published, clock());
    let first = alice.send_first(&mut at_alice, b"hello bob");
    let held = Vec::new();
    let unbound = open_from(
        &bob,
        &published.private,
        &alice.held_sender(),
        &held,
        &first,
    )
    .unwrap();
    let lent = unbound.untrusted_plaintext().to_vec();
    assert_eq!(text_of(&unbound), b"hello bob");
    assert_eq!(
        unbound.sender_identity_key(),
        &alice.identity.public_key().unwrap()
    );
    let binding = binding_of(&unbound);
    let bound = unbound.bind(&alice.peer(), &binding).unwrap();
    assert_eq!(*bound.plaintext, lent);
}

#[test]
fn a_first_message_from_an_unknown_sender_binds_and_the_session_answers() {
    let (alice, bob) = alice_and_bob();
    let published = bob.publish();
    let mut at_alice = alice.initiate(&bob, &published, clock());
    let first = alice.send_first(&mut at_alice, b"hello bob");
    let held = Vec::new();
    let unbound = open_from(
        &bob,
        &published.private,
        &alice.unknown_sender(),
        &held,
        &first,
    )
    .unwrap();
    let binding = binding_of(&unbound);
    let mut at_bob = unbound.bind(&alice.peer(), &binding).unwrap().session;
    let reply = at_bob.encrypt(b"hi alice").unwrap();
    assert_eq!(&**at_alice.decrypt(&reply).unwrap(), b"hi alice");
    // The session now lives at the address of the bound device.
    let held = vec![at_bob];
    assert!(held.held_session(&alice.peer()).unwrap().is_some());
}

// No effect before bind.

#[test]
fn opening_changes_no_held_session_and_spends_no_prekey_and_a_dropped_message_leaves_both() {
    let (alice, bob) = alice_and_bob();
    let published = bob.publish();
    let mut at_alice = alice.initiate(&bob, &published, clock());
    let first = alice.send_first(&mut at_alice, b"one");
    let at_bob = receive_first(&bob, &published.private, &alice, &Vec::new(), &first)
        .unwrap()
        .session;
    let held = vec![at_bob];
    let record_before = record_bytes(&held[0]);
    let prekeys_before = published.private.one_time_prekey_ids();

    let second = alice.send_first(&mut at_alice, b"two");
    let unbound = open_from(
        &bob,
        &published.private,
        &alice.held_sender(),
        &held,
        &second,
    )
    .unwrap();
    assert_eq!(record_bytes(&held[0]), record_before);
    assert_eq!(published.private.one_time_prekey_ids(), prekeys_before);
    drop(unbound);
    assert_eq!(record_bytes(&held[0]), record_before);
    assert_eq!(published.private.one_time_prekey_ids(), prekeys_before);
}

#[test]
fn a_failed_bind_leaves_the_held_session_the_prekeys_and_the_next_open_working() {
    let (alice, bob) = alice_and_bob();
    let published = bob.publish();
    let mut at_alice = alice.initiate(&bob, &published, clock());
    let first = alice.send_first(&mut at_alice, b"one");
    let mut held = vec![
        receive_first(&bob, &published.private, &alice, &Vec::new(), &first)
            .unwrap()
            .session,
    ];
    let record_before = record_bytes(&held[0]);
    let prekeys_before = published.private.one_time_prekey_ids();

    let forged = alice.send_first_with(&mut at_alice, |_| vec![0x42; 64], b"forged");
    let refused = receive_first(&bob, &published.private, &alice, &held, &forged);
    assert_eq!(refused.err(), Some(BindingError::Invalid));
    assert_eq!(record_bytes(&held[0]), record_before);
    assert_eq!(published.private.one_time_prekey_ids(), prekeys_before);

    // The held session still decrypts what its peer sends next.
    let reply = held[0].encrypt(b"hi").unwrap();
    assert_eq!(&**at_alice.decrypt(&reply).unwrap(), b"hi");
    let later = at_alice.encrypt(b"later").unwrap();
    assert_eq!(&**held[0].decrypt(&later).unwrap(), b"later");
}

#[test]
fn a_prekey_message_without_a_valid_binding_leaves_the_stored_record_unchanged() {
    let (alice, bob) = alice_and_bob();
    let published = bob.publish();
    let mut first_start = alice.initiate(&bob, &published, clock());
    let first = alice.send_first(&mut first_start, b"one");
    let held = vec![
        receive_first(&bob, &published.private, &alice, &Vec::new(), &first)
            .unwrap()
            .session,
    ];
    let record_before = record_bytes(&held[0]);

    // A second start (another base key) whose frame carries no binding of
    // this device: every wrong field is refused and the record stays as it was.
    let mut second_start = alice.initiate(&bob, &published, clock());
    for field in [
        vec![0; 64],
        vec![0xFF; 64],
        vec![1; 63],
        vec![1; 65],
        Vec::new(),
    ] {
        let message = alice.send_first_with(&mut second_start, |_| field.clone(), b"two");
        let unbound = open_from(
            &bob,
            &published.private,
            &alice.held_sender(),
            &held,
            &message,
        )
        .unwrap();
        let field_of_frame = unbound.untrusted_plaintext().get(..64).map(<[u8]>::to_vec);
        let refused = field_of_frame
            .as_deref()
            .map_or(Err(BindingError::Invalid), SessionBinding::from_bytes)
            .and_then(|binding| unbound.bind(&alice.peer(), &binding));
        assert_eq!(refused.err(), Some(BindingError::Invalid), "{field:?}");
        assert_eq!(record_bytes(&held[0]), record_before);
    }
}

// The refusals of V1 to V4.

#[test]
fn a_binding_by_another_device_key_of_the_account_is_refused() {
    let (alice, bob) = alice_and_bob();
    let published = bob.publish();
    // A sibling device (id 2) of the same account starts a session and its
    // message claims to come from device 1 of the account.
    let sibling = Party::of(SEED_A, 2);
    let mut at_sibling = sibling.initiate(&bob, &published, clock());
    let message = sibling.send_first(&mut at_sibling, b"i am device 1");
    let refused = receive_first(&bob, &published.private, &alice, &Vec::new(), &message);
    assert_eq!(refused.err(), Some(BindingError::Invalid));
    // Control: the sibling's own claim binds.
    let accepted = receive_first(&bob, &published.private, &sibling, &Vec::new(), &message);
    assert!(accepted.is_ok());
}

#[test]
fn a_first_message_from_the_revoked_holder_of_a_reused_id_is_refused() {
    let (old_holder, bob) = alice_and_bob();
    let published = bob.publish();
    let mut at_old = old_holder.initiate(&bob, &published, clock());
    let message = old_holder.send_first(&mut at_old, b"still me");
    // Bob's list now names the new holder of id 1 (same account, another key).
    let new_holder = Party::of(SEED_A, 1);
    assert_eq!(new_holder.device_id, old_holder.device_id);
    assert_ne!(new_holder.contact.key(), old_holder.contact.key());

    let refused = receive_first(&bob, &published.private, &new_holder, &Vec::new(), &message);
    assert_eq!(refused.err(), Some(BindingError::Invalid));
    // The new holder's own message binds.
    let mut at_new = new_holder.initiate(&bob, &published, clock());
    let own = new_holder.send_first(&mut at_new, b"the new device");
    assert!(receive_first(&bob, &published.private, &new_holder, &Vec::new(), &own).is_ok());
}

#[test]
fn a_binding_for_another_base_key_is_refused() {
    let (alice, bob) = alice_and_bob();
    let published = bob.publish();
    let mut first_state = alice.initiate(&bob, &published, clock());
    let mut second_state = alice.initiate(&bob, &published, clock());
    let for_first_state = alice.send_first_with(&mut first_state, |binding| binding.to_vec(), b"");
    let held = Vec::new();
    let first_binding = open_from(
        &bob,
        &published.private,
        &alice.held_sender(),
        &held,
        &for_first_state,
    )
    .unwrap()
    .untrusted_plaintext()[..64]
        .to_vec();
    // The binding of the first state moved into a message of the second state.
    let moved = alice.send_first_with(&mut second_state, |_| first_binding.clone(), b"moved");
    let refused = receive_first(&bob, &published.private, &alice, &Vec::new(), &moved);
    assert_eq!(refused.err(), Some(BindingError::Invalid));
    // Control: the second state's own binding verifies.
    let own = alice.send_first(&mut second_state, b"own");
    assert!(receive_first(&bob, &published.private, &alice, &Vec::new(), &own).is_ok());
}

#[test]
fn a_binding_for_another_responder_device_is_refused() {
    let (alice, bob) = alice_and_bob();
    let published = bob.publish();
    let mut at_alice = alice.initiate(&bob, &published, clock());
    let message = alice.send_first(&mut at_alice, b"for bob's device");
    // The same ciphertext reaches a receiver that holds the prekeys but whose
    // device key is another: the statement it rebuilds names that other key.
    let other_device_key = mothers::device_auth_public_key();
    let receiver = ReceiverDevice::new(
        &bob.identity,
        &bob.keys,
        other_device_key,
        &published.private,
        &bob.seen,
    )
    .unwrap();
    let held = Vec::new();
    let unbound =
        UnboundFirstMessage::open(receiver, &alice.held_sender(), &held, &message, clock())
            .unwrap();
    let binding = binding_of(&unbound);
    assert_eq!(
        unbound.bind(&alice.peer(), &binding).err(),
        Some(BindingError::Invalid)
    );
}

#[test]
fn a_binding_with_the_group_order_added_is_refused() {
    let (alice, bob) = alice_and_bob();
    let published = bob.publish();
    let mut at_alice = alice.initiate(&bob, &published, clock());
    let message = alice.send_first_with(
        &mut at_alice,
        |binding| with_group_order_added(binding).expect("s < L").to_vec(),
        b"two encodings",
    );
    let refused = receive_first(&bob, &published.private, &alice, &Vec::new(), &message);
    assert_eq!(refused.err(), Some(BindingError::Invalid));
}

#[test]
fn bind_refuses_a_device_that_is_not_the_claimed_account_and_id() {
    let (alice, bob) = alice_and_bob();
    let published = bob.publish();
    let mut at_alice = alice.initiate(&bob, &published, clock());
    let message = alice.send_first(&mut at_alice, b"hello");
    let held = Vec::new();
    for (other, why) in [
        (Party::of(SEED_A, 3), "another device id of the account"),
        (Party::of(SEED_C, 1), "another account"),
    ] {
        let unbound = open_from(
            &bob,
            &published.private,
            &alice.held_sender(),
            &held,
            &message,
        )
        .unwrap();
        let binding = binding_of(&unbound);
        assert_eq!(
            unbound.bind(&other.peer(), &binding).err(),
            Some(BindingError::DeviceMismatch),
            "{why}"
        );
    }
}

#[test]
fn a_first_message_whose_identity_is_not_the_claimed_account_is_refused() {
    let (alice, bob) = alice_and_bob();
    let published = bob.publish();
    let mut at_alice = alice.initiate(&bob, &published, clock());
    let message = alice.send_first(&mut at_alice, b"hello");
    let someone_else = Party::of(SEED_C, 1);
    let held = Vec::new();
    let refused = open_from(
        &bob,
        &published.private,
        &ProvisionalSender::unknown(
            &someone_else.public(),
            &someone_else.claim(),
            DeviceId::new(1).unwrap(),
        ),
        &held,
        &message,
    );
    assert_eq!(refused.err(), Some(CryptoError::UntrustedIdentity));
}

#[test]
fn the_binding_is_checked_on_every_prekey_message_also_one_that_continues_a_held_state() {
    let (alice, bob) = alice_and_bob();
    let published = bob.publish();
    let mut at_alice = alice.initiate(&bob, &published, clock());
    let first = alice.send_first(&mut at_alice, b"one");
    // Sent before any reply: still session-starting, same state, same base key.
    let again = alice.send_first(&mut at_alice, b"two");
    let forged = alice.send_first_with(&mut at_alice, |_| vec![9; 64], b"three");
    let held = vec![
        receive_first(&bob, &published.private, &alice, &Vec::new(), &first)
            .unwrap()
            .session,
    ];
    let record_before = record_bytes(&held[0]);
    assert!(receive_first(&bob, &published.private, &alice, &held, &again).is_ok());
    let refused = receive_first(&bob, &published.private, &alice, &held, &forged);
    assert_eq!(refused.err(), Some(BindingError::Invalid));
    assert_eq!(record_bytes(&held[0]), record_before);
}

// Replay.

#[test]
fn a_replayed_first_message_changes_no_stored_record() {
    let (alice, bob) = alice_and_bob();
    let published = bob.publish();
    let mut at_alice = alice.initiate(&bob, &published, clock());
    let first = alice.send_first(&mut at_alice, b"once");
    let held = vec![
        receive_first(&bob, &published.private, &alice, &Vec::new(), &first)
            .unwrap()
            .session,
    ];
    let record_before = record_bytes(&held[0]);
    let replayed = open_from(
        &bob,
        &published.private,
        &alice.held_sender(),
        &held,
        &first,
    );
    assert_eq!(replayed.err(), Some(CryptoError::DuplicateMessage));
    assert_eq!(record_bytes(&held[0]), record_before);
}

// The replays a held state no longer catches are in `session::seen_base_key`.

// The holder changes (step 5).

#[test]
fn a_list_that_changes_the_holder_reopens_on_the_new_holders_record() {
    let (old_holder, bob) = alice_and_bob();
    let new_holder = Party::of(SEED_A, 1);
    let published = bob.publish();

    // The new holder and Bob already talk: Bob holds a session with it.
    let mut first_state = new_holder.initiate(&bob, &published, clock());
    let first = new_holder.send_first(&mut first_state, b"one");
    let mut at_bob = receive_first(&bob, &published.private, &new_holder, &Vec::new(), &first)
        .unwrap()
        .session;
    let reply = at_bob.encrypt(b"hi").unwrap();
    first_state.decrypt(&reply).unwrap();
    let in_flight = first_state.encrypt(b"sent on the first state").unwrap();
    assert_eq!(in_flight[0], TAG_SIGNAL_MESSAGE);

    // The new holder starts a second state. Bob's list still names the old
    // holder; the attached list changes the holder.
    let mut second_state = new_holder.initiate(&bob, &published, clock());
    let second = new_holder.send_first(&mut second_state, b"two");
    let held = vec![at_bob];
    let unbound = open_from(
        &bob,
        &published.private,
        &old_holder.held_sender(),
        &held,
        &second,
    )
    .unwrap();
    let binding = binding_of(&unbound);
    let mut result = unbound.bind(&new_holder.peer(), &binding).unwrap().session;
    // The result continues the new holder's record: its older state opens the
    // message that was in flight.
    assert_eq!(
        &**result.decrypt(&in_flight).unwrap(),
        b"sent on the first state"
    );

    // Control: opened on an empty record, that state is unknown.
    let alone = receive_first(&bob, &published.private, &new_holder, &Vec::new(), &second).unwrap();
    let mut alone = alone.session;
    assert!(alone.decrypt(&in_flight).is_err());
}

#[test]
fn a_holder_change_to_a_device_without_a_record_reopens_on_an_empty_record() {
    let (old_holder, bob) = alice_and_bob();
    let new_holder = Party::of(SEED_A, 1);
    let published = bob.publish();

    // Bob holds a live session with the old holder only.
    let mut old_state = old_holder.initiate(&bob, &published, clock());
    let first = old_holder.send_first(&mut old_state, b"one");
    let mut at_bob = receive_first(&bob, &published.private, &old_holder, &Vec::new(), &first)
        .unwrap()
        .session;
    let reply = at_bob.encrypt(b"hi").unwrap();
    old_state.decrypt(&reply).unwrap();
    let in_flight = old_state.encrypt(b"sent by the old holder").unwrap();
    assert_eq!(in_flight[0], TAG_SIGNAL_MESSAGE);

    // The attached list names the new holder, of which Bob holds no record.
    let mut new_state = new_holder.initiate(&bob, &published, clock());
    let second = new_holder.send_first(&mut new_state, b"two");
    let held = vec![at_bob];
    let unbound = open_from(
        &bob,
        &published.private,
        &old_holder.held_sender(),
        &held,
        &second,
    )
    .unwrap();
    let binding = binding_of(&unbound);
    let mut result = unbound.bind(&new_holder.peer(), &binding).unwrap().session;

    // The result starts from an empty record: nothing of the old holder's
    // states carried over, so its in-flight message does not open.
    assert!(result.decrypt(&in_flight).is_err());
    let reply = result.encrypt(b"hi new").unwrap();
    assert_eq!(&**new_state.decrypt(&reply).unwrap(), b"hi new");
}

// Simultaneous initiation.

#[test]
fn simultaneous_initiation_converges_on_one_two_way_session() {
    let (alice, bob) = alice_and_bob();
    let (for_alice, for_bob) = (alice.publish(), bob.publish());
    let mut alice_started = alice.initiate(&bob, &for_bob, clock());
    let mut bob_started = bob.initiate(&alice, &for_alice, clock());
    let from_alice = alice.send_first(&mut alice_started, b"alice first");
    let from_bob = bob.send_first(&mut bob_started, b"bob first");

    let at_bob = receive_first(
        &bob,
        &for_bob.private,
        &alice,
        &vec![bob_started],
        &from_alice,
    )
    .unwrap();
    let at_alice = receive_first(
        &alice,
        &for_alice.private,
        &bob,
        &vec![alice_started],
        &from_bob,
    )
    .unwrap();
    assert_eq!(&at_bob.plaintext[64..], b"alice first");
    assert_eq!(&at_alice.plaintext[64..], b"bob first");
    let (mut at_alice, mut at_bob) = (at_alice.session, at_bob.session);
    // Each bound state entered a record that was already `0x02` (R2): no R3 fetch.
    assert_eq!(at_alice.provenance(), SessionProvenance::SendReady);
    assert_eq!(at_bob.provenance(), SessionProvenance::SendReady);
    // Each side started a session too, but its current state is now the one the
    // peer started: nothing session-starting is left to bind (I1).
    assert_eq!(
        at_alice
            .session_binding(&alice.device_key, &alice.list)
            .err(),
        Some(BindingError::NotSessionStarting)
    );
    assert_eq!(
        at_bob.session_binding(&bob.device_key, &bob.list).err(),
        Some(BindingError::NotSessionStarting)
    );

    // Alice answers on the state she bound; Bob opens it through his archived
    // state and from then on both use that one state.
    let a1 = at_alice.encrypt(b"alice second").unwrap();
    assert_eq!(a1[0], TAG_SIGNAL_MESSAGE);
    assert_eq!(&**at_bob.decrypt(&a1).unwrap(), b"alice second");
    let b1 = at_bob.encrypt(b"bob second").unwrap();
    assert_eq!(b1[0], TAG_SIGNAL_MESSAGE);
    assert_eq!(&**at_alice.decrypt(&b1).unwrap(), b"bob second");
    let a2 = at_alice.encrypt(b"alice third").unwrap();
    assert_eq!(&**at_bob.decrypt(&a2).unwrap(), b"alice third");
}

// Everything that is not a first message, and the temporary linking identity.

#[test]
fn a_ratchet_message_is_not_a_first_message() {
    let (alice, bob) = alice_and_bob();
    let published = bob.publish();
    let mut at_alice = alice.initiate(&bob, &published, clock());
    let first = alice.send_first(&mut at_alice, b"hello");
    let mut at_bob = receive_first(&bob, &published.private, &alice, &Vec::new(), &first)
        .unwrap()
        .session;
    let ratchet = at_bob.encrypt(b"hi").unwrap();
    assert_eq!(ratchet[0], TAG_SIGNAL_MESSAGE);
    let held = Vec::new();
    let refused = open_from(
        &alice,
        &published.private,
        &bob.held_sender(),
        &held,
        &ratchet,
    );
    assert_eq!(refused.err(), Some(CryptoError::MalformedMessage));
}

#[test]
fn the_copies_refuse_a_ratchet_message_whatever_the_caller_checked() {
    let (alice, bob) = alice_and_bob();
    let published = bob.publish();
    let mut at_alice = alice.initiate(&bob, &published, clock());
    let first = alice.send_first(&mut at_alice, b"hello");
    let mut at_bob = receive_first(&bob, &published.private, &alice, &Vec::new(), &first)
        .unwrap()
        .session;
    let reply = at_bob.encrypt(b"hi").unwrap();
    at_alice.decrypt(&reply).unwrap();
    let ratchet = at_alice.encrypt(b"second").unwrap();
    assert_eq!(ratchet[0], TAG_SIGNAL_MESSAGE);
    let sender = alice.held_sender();
    let refused = copies::open_on_copies(
        bob.receiver(&published.private),
        sender.address().unwrap(),
        alice.public(),
        None,
        &ratchet,
        &clock(),
    );
    assert_eq!(refused.err(), Some(CryptoError::MalformedMessage));
}

#[test]
fn input_past_the_limit_or_that_does_not_parse_is_refused_before_any_work() {
    let (alice, bob) = alice_and_bob();
    let published = bob.publish();
    let held = Vec::new();
    let sender = alice.held_sender();
    let too_large = vec![3_u8; MAX_CIPHERTEXT_BYTES + 1];
    assert_eq!(
        open_from(&bob, &published.private, &sender, &held, &too_large).err(),
        Some(CryptoError::MessageTooLarge)
    );
    for garbage in [Vec::new(), vec![3_u8; 64], vec![9_u8; 8]] {
        assert_eq!(
            open_from(&bob, &published.private, &sender, &held, &garbage).err(),
            Some(CryptoError::MalformedMessage),
            "{garbage:?}"
        );
    }
}

/// The linking provisioning is a `PreKeySignalMessage` to the new
/// device's temporary identity. The inbox path opens only messages addressed to
/// the receiving device's own identity and prekeys; there is no own-account
/// path around `bind`.
#[test]
fn a_message_to_a_temporary_linking_identity_is_never_opened_by_the_inbox_path() {
    let (primary, linked) = alice_and_bob();
    let temporary = Seed::from_provisioning(SEED_C).unwrap().identity().unwrap();
    let temporary_id = LinkingTemporaryId::of(&temporary.public_key().unwrap());
    let (temporary_bundle, temporary_private) = generate_prekeys_with_registration_id(
        &temporary,
        DeviceId::new(1).unwrap(),
        RegistrationId::generate(),
        clock().as_ref(),
    )
    .unwrap();
    let mut provisioning = Session::initiate_unbound_for_test(
        &primary.identity,
        &primary.keys,
        primary.device_id,
        RegistrationId::generate(),
        temporary_id.as_bytes(),
        &temporary_bundle,
        clock(),
    );
    let message = provisioning.encrypt_unguarded_for_test(b"provisioning");

    // The device's inbox (here, the linked device's own identity and prekeys):
    // the message is not for it and does not open, so no session can come of it.
    let own_prekeys = linked.publish().private;
    let held = Vec::new();
    for sender in [primary.held_sender(), primary.unknown_sender()] {
        let refused = open_from(&linked, &own_prekeys, &sender, &held, &message);
        assert!(
            matches!(
                refused.err(),
                Some(CryptoError::InvalidBundle | CryptoError::DecryptionFailed)
            ),
            "opened by the inbox path"
        );
    }
    // Control: the temporary identity's own flow opens it (only that flow does).
    let mut linking = Session::accept_unbound_for_test(
        &temporary,
        temporary_id.as_bytes(),
        &temporary_private,
        &primary.keys,
        primary.device_id,
        clock(),
    );
    assert_eq!(
        linking.decrypt_unguarded_for_test(&message),
        b"provisioning"
    );
}

#[test]
fn every_session_starting_message_of_one_start_names_the_same_base_key() {
    let (alice, bob) = alice_and_bob();
    let published = bob.publish();
    let mut session = alice.initiate(&bob, &published, clock());
    let held = Vec::new();
    let mut base_keys = Vec::new();
    for round in 0_u8..3 {
        let sealed = alice.send_first(&mut session, &[round; 4]);
        let unbound = open_from(
            &bob,
            &published.private,
            &alice.held_sender(),
            &held,
            &sealed,
        )
        .unwrap();
        base_keys.push(unbound.message.wire_base_key());
    }
    assert_eq!(base_keys[0], base_keys[1]);
    assert_eq!(base_keys[1], base_keys[2]);
}

// AccountId v2: one classical key belongs to many accounts (spec section
// 3.13.7). The twin below shares Alice's classical key and device id and has
// another PQ key: the conflicting signer's mode (b), which no product path
// mints and a holder of Alice's classical private key can.

/// Alice, Bob, and the twin account of Alice's classical key.
fn alice_bob_and_twin() -> (Party, Party, Party) {
    let alice = Party::of(mothers::provisioning_a(), 1);
    let twin = Party::sharing_the_classical_key_of(
        mothers::provisioning_a(),
        mothers::provisioning_c(),
        1,
    );
    assert_eq!(twin.public(), alice.public());
    assert_eq!(twin.device_id, alice.device_id);
    assert_ne!(twin.keys.account_id(), alice.keys.account_id());
    (alice, Party::of(mothers::provisioning_b(), 2), twin)
}

/// The identity and device-id halves of the check pass for the twin's device;
/// only the account half refuses it, before the binding is read.
#[test]
fn a_first_message_bound_to_a_device_of_another_account_is_refused_with_device_mismatch() {
    let (alice, bob, twin) = alice_bob_and_twin();
    let published = bob.publish();
    let mut at_alice = alice.initiate(&bob, &published, clock());
    let first = alice.send_first(&mut at_alice, b"hello bob");
    let held = Vec::new();
    let sender = alice.unknown_sender();

    let unbound = open_from(&bob, &published.private, &sender, &held, &first).unwrap();
    let binding = binding_of(&unbound);
    assert_eq!(
        unbound.bind(&twin.peer(), &binding).err(),
        Some(BindingError::DeviceMismatch)
    );
    // Control: the sender's own device binds the same message.
    let unbound = open_from(&bob, &published.private, &sender, &held, &first).unwrap();
    assert!(unbound.bind(&alice.peer(), &binding).is_ok());
}

/// Alice's real classical key with the claim of another PQ key names the twin,
/// not the held holder; the twin's key with Alice's claim names Alice, not the
/// twin's holder.
#[test]
fn a_held_provisional_sender_whose_claim_names_another_account_is_refused() {
    let (alice, _, twin) = alice_bob_and_twin();
    assert_eq!(
        ProvisionalSender::held(&alice.contact, &alice.public(), &twin.claim()).err(),
        Some(CryptoError::UntrustedIdentity)
    );
    assert_eq!(
        ProvisionalSender::held(&twin.contact, &twin.public(), &alice.claim()).err(),
        Some(CryptoError::UntrustedIdentity)
    );
    assert!(ProvisionalSender::held(&alice.contact, &alice.public(), &alice.claim()).is_ok());
}

/// Two accounts with one classical key: two store addresses, two sessions and
/// two safety numbers, and neither account's key is expected at the other's
/// address.
#[test]
fn two_accounts_sharing_a_classical_key_are_two_peers() {
    let (alice, bob, twin) = alice_bob_and_twin();
    let addresses = [
        alice.peer().address().unwrap(),
        twin.peer().address().unwrap(),
    ];
    assert!(addresses[0] != addresses[1]);

    let published = bob.publish();
    for (sender, own, other) in [
        (&alice, &addresses[0], &addresses[1]),
        (&twin, &addresses[1], &addresses[0]),
    ] {
        let mut at_sender = sender.initiate(&bob, &published, clock());
        let first = sender.send_first(&mut at_sender, b"hello bob");
        let at_bob = receive_first(&bob, &published.private, sender, &Vec::new(), &first)
            .unwrap()
            .session;
        assert!(&at_bob.remote == own);
        assert_eq!(
            at_bob.identity.expected_key(own),
            Some(*sender.public().curve_key())
        );
        assert_eq!(at_bob.identity.expected_key(other), None);
    }

    let with_alice = SafetyNumber::between(&bob.keys, &alice.keys).unwrap();
    let with_twin = SafetyNumber::between(&bob.keys, &twin.keys).unwrap();
    assert_ne!(with_alice.digits(), with_twin.digits());
}
