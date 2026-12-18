// SPDX-License-Identifier: AGPL-3.0-only
//! Two accounts exchange messages through
//! device-bound sessions. The recipient is a `RemoteDevice` of a verified
//! `DeviceList` and a `VerifiedDeviceBundle`, the way a client reads them from
//! the directory; the receiver reads the sender's records from the first
//! message itself, verifies them with no lookup and binds the session to the
//! device key (ADR 0011 section 2.6, CB1). Real libsignal sessions, real
//! signatures.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::support;

use pigeon_core::{
    envelope::Envelope,
    error::CoreError,
    inbox::{Inbox, ReceivingDevice},
    outbound::OutboundConversation,
    own_list::{GrantedChange, PasswordListChange, VerifiedJoin, VerifiedOwnList, sign_own_list},
    padding,
    payload::{OutgoingPayload, SizeClass},
    registration::{FIRST_VERSION, network_ids},
};
use pigeon_crypto::{
    account::claim::ClaimedPqKeyHash,
    device::DeviceId,
    device_auth::DeviceAuthKey,
    error::{CryptoError, RecordError},
    identity_records::{
        RecordSigner, device_list::VerifiedDeviceList, identity_doc::VerifiedIdentityDoc,
        listing_grant::ListingGrant,
    },
    mailbox_write_key::MailboxWriteKey,
    mothers,
    session::{
        Session, binding::BindingError, peer::SessionPeer, provenance::SessionProvenance,
        record::SessionRecordAddress,
    },
    write_grant::{GrantNode, WriteGrant},
};
use pigeon_proto::{identity_records::NetworkId, mailbox_id::MailboxId};
use support::{
    ALICE_SEED, BOB_SEED, MALLORY_SEED, Peer, Refused, clock, held_sessions, open_first,
    open_first_as_holder, peer, peer_holding, start,
};

/// The claim an honest `sender` writes: its own `pq_key_hash`.
fn claim_of(sender: &Peer) -> ClaimedPqKeyHash {
    ClaimedPqKeyHash::from_bytes(*sender.account.keys().unwrap().pq_key_hash().as_bytes())
}

/// The second device of the account behind `owner`, as a verifier reads it
/// from a newer `DeviceList` that lists the first device and a new device with
/// id 2 under a key of its own, with the verified keys of the account.
/// The second device of `owner`'s account as a session peer, and the newer
/// list that links it.
fn second_device_with_list(owner: &Peer) -> (SessionPeer, Vec<u8>) {
    let identity = owner.account.identity().unwrap();
    let identity_pq = owner.account.identity_pq().unwrap();
    let signer = RecordSigner::new(&identity, &identity_pq).unwrap();
    let networks = network_ids(&[b"public".to_vec()]).unwrap();
    let doc_bytes = signer.identity_doc(FIRST_VERSION, networks, None).unwrap();
    let doc =
        VerifiedIdentityDoc::verify(&doc_bytes, &owner.account.account_id().unwrap(), None, None)
            .unwrap();
    let second_id = DeviceId::new(2).unwrap();
    let first = VerifiedOwnList::verify(owner.device_list.clone(), doc.keys()).unwrap();
    let join = VerifiedJoin::of(&owner.account.account_id().unwrap(), &[&first]).unwrap();
    let second_key = DeviceAuthKey::generate_for_tests().unwrap();
    let linked = sign_own_list(
        &owner.account,
        &join,
        &[],
        GrantedChange::Password(
            PasswordListChange::ListLinked(second_key.public_key().unwrap()),
            ListingGrant::for_tests(&owner.account.identity().unwrap().public_key().unwrap())
                .take()
                .unwrap(),
        ),
    )
    .unwrap();
    let bytes = linked.into_intended().without_exemption().into_bytes();
    let list = VerifiedDeviceList::verify(&bytes, doc.keys(), None).unwrap();
    let second = SessionPeer::new(doc.keys(), &list.active_device(second_id).unwrap()).unwrap();
    (second, bytes)
}

fn second_device_of(owner: &Peer) -> SessionPeer {
    second_device_with_list(owner).0
}

fn roundtrip(with_one_time_prekey: bool) {
    let alice = peer(ALICE_SEED, false);
    let mut bob = peer(BOB_SEED, with_one_time_prekey);
    let mut conversation = start(&alice.account, &bob);
    let mut inbox = bob.inbox();

    let first = alice.seal(&mut conversation, b"DEVICE-BOUND-first");
    let claimed = Inbox::peek_sender(&first).unwrap();
    assert_eq!(claimed.account_id, *alice.remote.account_id());
    assert_eq!(claimed.device_id, alice.remote.device_id());
    assert!(Inbox::starts_session(&first).unwrap());
    let opened = open_first(&bob, &mut inbox, &first, None).unwrap();
    assert_eq!(opened.plaintext.as_slice(), b"DEVICE-BOUND-first");
    assert_eq!(opened.sender_time_ms(), Some(support::TEST_SENT_MS));

    // Until a reply arrives the next message is session-starting too: it
    // carries its own binding and goes through bind again, also now that the
    // sender is a held contact (V5).
    let second = alice.seal(&mut conversation, b"DEVICE-BOUND-second");
    assert!(Inbox::starts_session(&second).unwrap());
    let opened = open_first(&bob, &mut inbox, &second, Some(&alice.remote)).unwrap();
    assert_eq!(opened.plaintext.as_slice(), b"DEVICE-BOUND-second");
    assert_eq!(opened.sender_time_ms(), Some(support::TEST_SENT_MS));
}

#[test]
fn a_device_bound_message_is_opened_with_a_one_time_prekey() {
    roundtrip(true);
}

#[test]
fn a_device_bound_message_is_opened_without_a_one_time_prekey() {
    roundtrip(false);
}

/// Spec section 3.13.7: every envelope of a conversation names its sender by
/// the own identity key and the own `pq_key_hash` of the seed pair, on the
/// session-starting message and on a resumed session alike, so the receiver
/// reads the sender's v2 account from the header and the message opens there.
#[test]
fn the_outbound_envelope_carries_the_senders_own_pq_key_hash() {
    let alice = peer(ALICE_SEED, false);
    let mut bob = peer(BOB_SEED, false);
    let expected = mothers::account_keys_a().unwrap();
    let mut conversation = start(&alice.account, &bob);
    let mut alice_sessions = support::MemorySessions::default();
    let first = alice.seal(&mut conversation, b"first");
    conversation.commit(&mut alice_sessions).unwrap();
    let session = Session::import_stored(
        &alice_sessions,
        &alice.account.identity().unwrap(),
        alice.account.keys().unwrap(),
        alice.account.device_id(),
        alice.account.registration_id(),
        &bob.remote_with_keys,
        clock(),
    )
    .unwrap()
    .expect("the commit stored the record");
    let second = alice.seal(
        &mut OutboundConversation::resume(&alice.account, session).unwrap(),
        b"second",
    );

    for blob in [&first, &second] {
        let envelope = Envelope::decode(blob).unwrap();
        assert_eq!(
            envelope.sender_claim.as_bytes(),
            expected.pq_key_hash().as_bytes()
        );
        assert_eq!(&envelope.sender_identity, expected.identity_public_key());
        assert_eq!(
            Inbox::peek_sender(blob).unwrap().account_id,
            *expected.account_id()
        );
    }
    let mut inbox = bob.inbox();
    let opened = open_first(&bob, &mut inbox, &first, None).unwrap();
    assert_eq!(opened.plaintext.as_slice(), b"first");
    let opened = open_first(&bob, &mut inbox, &second, Some(&alice.remote)).unwrap();
    assert_eq!(opened.plaintext.as_slice(), b"second");
}

/// Alice's first message with Bob's `pq_key_hash` as the claim: Alice's
/// identity key and that claim name another account than Alice's. A receiver
/// that verified Alice's records anyway and hands Alice's verified device to
/// the bind cannot bind it, because the bind refuses a device of another
/// account than the claimed one; the honest receiver stops before, at the
/// record verify for the claimed account. The real message binds.
#[test]
fn a_first_message_whose_header_claims_another_pq_key_hash_does_not_bind() {
    let alice = peer(ALICE_SEED, false);
    let mut bob = peer(BOB_SEED, false);
    let real = alice.first_message_to(&bob, b"from alice");
    let mut forged = Envelope::decode(&real).unwrap();
    forged.sender_claim = claim_of(&bob);
    let forged = forged.encode();
    let mut inbox = bob.inbox();
    {
        let identity = bob.account.identity().unwrap();
        let held = held_sessions(&bob, &identity, &inbox);
        let receiver = ReceivingDevice::new(
            &identity,
            bob.account.keys().unwrap(),
            bob.device_key.public_key().unwrap(),
        );
        let pending = inbox
            .begin_first_message(&receiver, &forged, None, &held, &inbox.seen)
            .unwrap();
        assert_ne!(
            pending.claimed_sender().account_id,
            *alice.remote.account_id()
        );

        let refused = pending.bind(&alice.remote_with_keys);

        assert!(matches!(
            refused,
            Err(CoreError::Binding(BindingError::DeviceMismatch))
        ));
    }
    assert!(matches!(
        open_first(&bob, &mut inbox, &forged, None),
        Err(Refused::Record(RecordError::WrongAccount))
    ));
    let opened = open_first(&bob, &mut inbox, &real, None).unwrap();
    assert_eq!(opened.plaintext.as_slice(), b"from alice");
}

#[test]
fn a_bundle_verified_for_another_device_is_refused() {
    let alice = peer(ALICE_SEED, false);
    let bob = peer(BOB_SEED, false);
    let mallory = peer(MALLORY_SEED, false);

    let result = OutboundConversation::start_to_device(
        &alice.account,
        &bob.remote,
        &mallory.bundle,
        None,
        clock(),
    );

    assert_eq!(
        result.err(),
        Some(CoreError::Crypto(CryptoError::InvalidBundle))
    );
}

#[test]
fn a_blob_from_another_device_than_the_held_one_is_refused_and_spends_no_prekeys() {
    let alice = peer(ALICE_SEED, false);
    let mallory = peer(MALLORY_SEED, false);
    let mut bob = peer(BOB_SEED, false);
    let first = alice.first_message_to(&bob, b"from alice");
    let mut inbox = bob.inbox();

    // The held contact says the holder of the claimed id is Mallory's device.
    let result = open_first(&bob, &mut inbox, &first, Some(&mallory.remote));

    assert!(matches!(
        result,
        Err(Refused::Core(CoreError::SenderMismatch))
    ));
    let opened = open_first(&bob, &mut inbox, &first, None).unwrap();
    assert_eq!(opened.plaintext.as_slice(), b"from alice");
}

#[test]
fn a_new_holder_of_a_device_id_starts_a_session_beside_the_old_one_and_never_reaches_it() {
    let old_alice = peer(ALICE_SEED, false);
    // Same account and device id, another device key: the id was reused.
    let new_alice = peer(ALICE_SEED, false);
    assert_eq!(old_alice.remote.device_id(), new_alice.remote.device_id());
    assert_ne!(old_alice.remote.key(), new_alice.remote.key());
    let mut bob = peer(BOB_SEED, false);
    let mut old_conversation = start(&old_alice.account, &bob);
    let first = old_alice.seal(&mut old_conversation, b"old");
    let later = old_alice.seal(&mut old_conversation, b"old again");
    let from_new = new_alice.first_message_to(&bob, b"new");
    let mut inbox = bob.inbox();
    open_first(&bob, &mut inbox, &first, None).unwrap();

    let opened_new = open_first(&bob, &mut inbox, &from_new, None).unwrap();
    let opened_later = open_first(&bob, &mut inbox, &later, Some(&old_alice.remote)).unwrap();

    assert_eq!(opened_new.plaintext.as_slice(), b"new");
    assert_eq!(opened_later.plaintext.as_slice(), b"old again");
}

#[test]
fn a_replayed_device_bound_blob_is_refused() {
    let alice = peer(ALICE_SEED, false);
    let mut bob = peer(BOB_SEED, false);
    let first = alice.first_message_to(&bob, b"once");
    let mut inbox = bob.inbox();
    open_first(&bob, &mut inbox, &first, None).unwrap();

    let result = open_first(&bob, &mut inbox, &first, Some(&alice.remote));

    assert!(matches!(
        result,
        Err(Refused::Core(CoreError::Crypto(
            CryptoError::DuplicateMessage
        )))
    ));
}

#[test]
fn a_blob_of_one_device_is_refused_for_another_device_id_of_the_same_account() {
    let alice = peer(ALICE_SEED, false);
    let alice_second_device = second_device_of(&alice);
    assert_eq!(
        alice.remote.account_id(),
        alice_second_device.device().account_id()
    );
    assert_ne!(
        alice.remote.device_id(),
        alice_second_device.device().device_id()
    );
    let mut bob = peer(BOB_SEED, false);
    let first = alice.first_message_to(&bob, b"from device one");
    let mut inbox = bob.inbox();

    let result = open_first(&bob, &mut inbox, &first, Some(alice_second_device.device()));

    assert!(matches!(
        result,
        Err(Refused::Core(CoreError::SenderMismatch))
    ));
    let opened = open_first(&bob, &mut inbox, &first, None).unwrap();
    assert_eq!(opened.plaintext.as_slice(), b"from device one");
}

#[test]
fn a_bundle_of_one_device_is_refused_for_another_device_id_of_the_same_account() {
    let alice = peer(ALICE_SEED, false);
    let bob = peer(BOB_SEED, false);
    let bob_second_device = second_device_of(&bob);

    let result = OutboundConversation::start_to_device(
        &alice.account,
        bob_second_device.device(),
        &bob.bundle,
        None,
        clock(),
    );

    assert_eq!(
        result.err(),
        Some(CoreError::Crypto(CryptoError::InvalidBundle))
    );
}

#[test]
fn a_blob_that_is_not_an_envelope_has_no_claimed_sender() {
    assert!(matches!(
        Inbox::peek_sender(b"not a blob"),
        Err(CoreError::Envelope(_))
    ));
}

// A first message that does not open costs the held set nothing.

/// `blob` with the ciphertext of its envelope replaced by `ciphertext`.
fn with_ciphertext(blob: &[u8], ciphertext: Vec<u8>) -> Vec<u8> {
    let mut envelope = Envelope::decode(blob).unwrap();
    envelope.ciphertext = ciphertext;
    envelope.encode()
}

/// The ciphertexts a hostile mailbox writer can derive from a real first
/// message: garbled, truncated and bit-flipped in the body and in the MAC.
fn broken_ciphertexts(blob: &[u8]) -> Vec<(&'static str, Vec<u8>)> {
    let ciphertext = Envelope::decode(blob).unwrap().ciphertext;
    let last = ciphertext.len() - 1;
    let flip = |at: usize| {
        let mut flipped = ciphertext.clone();
        flipped[at] ^= 0x01;
        flipped
    };
    let mut garbled = vec![3_u8];
    garbled.extend((0..last).map(|i| u8::try_from(i % 251).unwrap() ^ 0xa5));
    vec![
        ("garbled", garbled),
        ("truncated", ciphertext[..ciphertext.len() / 2].to_vec()),
        ("flipped in the body", flip(last / 2)),
        ("flipped in the MAC", flip(last)),
    ]
}

#[test]
fn a_first_blob_that_does_not_open_leaves_the_held_set_able_to_open_the_real_one() {
    let alice = peer(ALICE_SEED, false);
    let mut bob = peer(BOB_SEED, true);
    let first = alice.first_message_to(&bob, b"the real one");
    let mut inbox = bob.inbox();
    let held_before = inbox.held_prekeys().one_time_prekey_ids();
    assert_eq!(held_before.len(), 1);

    for (name, ciphertext) in broken_ciphertexts(&first) {
        let broken = with_ciphertext(&first, ciphertext);
        let result = open_first(&bob, &mut inbox, &broken, Some(&alice.remote));
        assert!(result.is_err(), "{name} must not open");
        assert_eq!(inbox.held_prekeys().one_time_prekey_ids(), held_before);
    }

    let opened = open_first(&bob, &mut inbox, &first, Some(&alice.remote)).unwrap();
    assert_eq!(opened.plaintext.as_slice(), b"the real one");
}

#[test]
fn a_first_blob_with_bad_padding_leaves_the_held_set_able_to_open_the_real_one() {
    let alice = peer(ALICE_SEED, false);
    let mut bob = peer(BOB_SEED, true);
    // A genuine session-starting message whose plaintext is not padded: sealed
    // with its binding, the only way a device-bound session seals one.
    let mut unpadded_session = Session::initiate_to_device_with_registration_id(
        &alice.account.identity().unwrap(),
        alice.account.keys().unwrap(),
        alice.account.device_id(),
        alice.account.registration_id(),
        &bob.remote,
        &bob.bundle,
        bob.one_time_prekey.as_ref(),
        clock(),
    )
    .unwrap();
    let pending = unpadded_session
        .session_binding(&alice.device_key, &alice.own_list)
        .unwrap();
    let unpadded = Envelope {
        sender_identity: alice.account.identity().unwrap().public_key().unwrap(),
        sender_claim: claim_of(&alice),
        sender_device: alice.account.device_id(),
        ciphertext: pending.seal(b"no padding header").unwrap(),
    }
    .encode();
    let real = alice.first_message_to(&bob, b"padded");
    let mut inbox = bob.inbox();
    let held_before = inbox.held_prekeys().one_time_prekey_ids();

    let result = open_first(&bob, &mut inbox, &unpadded, Some(&alice.remote));

    assert!(matches!(result, Err(Refused::Core(CoreError::Padding(_)))));
    assert_eq!(inbox.held_prekeys().one_time_prekey_ids(), held_before);
    let opened = open_first(&bob, &mut inbox, &real, Some(&alice.remote)).unwrap();
    assert_eq!(opened.plaintext.as_slice(), b"padded");
}

#[test]
fn a_forged_first_message_in_the_name_of_a_contact_leaves_the_held_set_able_to_open_the_real_one() {
    let alice = peer(ALICE_SEED, false);
    let mallory = peer(MALLORY_SEED, false);
    let mut bob = peer(BOB_SEED, true);
    let real = alice.first_message_to(&bob, b"from alice");
    // Mallory's own first message to Bob, under Alice's name: the envelope
    // names Alice (her identity key and her claim) and her device, the key
    // agreement inside is Mallory's.
    let from_mallory = mallory.first_message_to(&bob, b"from mallory");
    let mut forged = Envelope::decode(&from_mallory).unwrap();
    forged.sender_identity = alice.account.identity().unwrap().public_key().unwrap();
    forged.sender_claim = claim_of(&alice);
    forged.sender_device = alice.remote.device_id();
    // The same first message from Alice's account on a device id she does not
    // have in the list she attached.
    let mut wrong_device = Envelope::decode(&real).unwrap();
    wrong_device.sender_device = DeviceId::new(9).unwrap();
    let mut inbox = bob.inbox();
    let held_before = inbox.held_prekeys().one_time_prekey_ids();

    let wrong_key = open_first(&bob, &mut inbox, &forged.encode(), Some(&alice.remote));
    assert!(matches!(
        wrong_key,
        Err(Refused::Core(CoreError::Crypto(
            CryptoError::UntrustedIdentity
        )))
    ));
    assert_eq!(inbox.held_prekeys().one_time_prekey_ids(), held_before);
    let wrong_id = open_first(
        &bob,
        &mut inbox,
        &wrong_device.encode(),
        Some(&alice.remote),
    );
    assert!(matches!(
        wrong_id,
        Err(Refused::Core(CoreError::SenderMismatch))
    ));
    // Without a held contact the id is only a claim: the attached list names
    // no active holder of device 9, so the message does not bind.
    let unheld_id = open_first(&bob, &mut inbox, &wrong_device.encode(), None);
    assert!(matches!(unheld_id, Err(Refused::NoActiveHolder)));
    assert_eq!(inbox.held_prekeys().one_time_prekey_ids(), held_before);

    let opened = open_first(&bob, &mut inbox, &real, Some(&alice.remote)).unwrap();
    assert_eq!(opened.plaintext.as_slice(), b"from alice");
}

#[test]
fn a_replayed_first_message_whose_one_time_prekey_is_spent_is_refused_without_a_second_plaintext() {
    let alice = peer(ALICE_SEED, false);
    let mut bob = peer(BOB_SEED, true);
    let first = alice.first_message_to(&bob, b"once");
    let spent = support::claimed_prekey_id(&first).unwrap();
    let mut inbox = bob.inbox();
    // The prekey was spent before this inbox existed: it was removed from the
    // profile record and resealed, so the first message finds nothing.
    assert!(inbox.remove_spent_one_time_prekey(spent));
    assert!(!inbox.remove_spent_one_time_prekey(spent));

    let result = open_first(&bob, &mut inbox, &first, Some(&alice.remote));

    assert!(
        matches!(result, Err(Refused::Core(CoreError::Crypto(_)))),
        "a typed crypto error, no plaintext"
    );
    assert!(!inbox.held_prekeys().one_time_prekey_ids().contains(&spent));
}

#[test]
fn the_held_set_keeps_the_spent_prekey_after_an_open_until_the_caller_removes_it() {
    let alice = peer(ALICE_SEED, false);
    let mut bob = peer(BOB_SEED, true);
    let first = alice.first_message_to(&bob, b"once");
    let mut inbox = bob.inbox();
    let opened = open_first(&bob, &mut inbox, &first, None).unwrap();
    let spent = opened.spent_one_time_prekey.unwrap();
    assert!(inbox.held_prekeys().one_time_prekey_ids().contains(&spent));

    assert!(inbox.remove_spent_one_time_prekey(spent));

    assert_eq!(
        inbox.held_prekeys().one_time_prekey_ids(),
        Vec::<u32>::new()
    );
}

#[test]
fn a_two_holder_inbox_keeps_a_session_per_device_key() {
    // Two holders of one id, both opened: the inbox holds one session each.
    let first_holder = peer_holding(ALICE_SEED, 0);
    let second_holder = peer_holding(ALICE_SEED, 0);
    let mut bob = peer(BOB_SEED, false);
    let mut inbox = bob.inbox();
    let one = first_holder.first_message_to(&bob, b"one");
    let two = second_holder.first_message_to(&bob, b"two");

    assert_eq!(
        open_first(&bob, &mut inbox, &one, None)
            .unwrap()
            .plaintext
            .as_slice(),
        b"one"
    );
    assert_eq!(
        open_first(&bob, &mut inbox, &two, None)
            .unwrap()
            .plaintext
            .as_slice(),
        b"two"
    );
}

#[test]
fn a_message_that_is_not_a_first_message_is_refused_by_the_first_message_path() {
    // `begin_first_message` opens only a session-starting message: anything
    // else has no session to continue.
    let alice = peer(ALICE_SEED, false);
    let mut bob = peer(BOB_SEED, false);
    let ratchet = Envelope {
        sender_identity: alice.account.identity().unwrap().public_key().unwrap(),
        sender_claim: claim_of(&alice),
        sender_device: alice.account.device_id(),
        ciphertext: vec![2, 0, 0, 0],
    }
    .encode();
    let mut inbox = bob.inbox();

    let result = open_first(&bob, &mut inbox, &ratchet, None);

    assert!(matches!(result, Err(Refused::Core(CoreError::Crypto(_)))));
    assert_eq!(
        Inbox::starts_session(&ratchet).err(),
        Some(CoreError::Crypto(CryptoError::MalformedMessage))
    );
}

#[test]
fn the_established_path_refuses_a_session_starting_message() {
    let alice = peer(ALICE_SEED, false);
    let mut bob = peer(BOB_SEED, false);
    let first = alice.first_message_to(&bob, b"hello");
    let mut inbox = bob.inbox();

    // No session yet: only a first message can start one.
    assert_eq!(
        inbox
            .open_established(&bob, &first, &alice.remote_with_keys)
            .err(),
        Some(CoreError::NoSession)
    );
    open_first(&bob, &mut inbox, &first, None).unwrap();
    // With the session held, a session-starting message is still not for this
    // path: it needs its own bind (V5).
    assert_eq!(
        inbox
            .open_established(&bob, &first, &alice.remote_with_keys)
            .err(),
        Some(CoreError::Crypto(CryptoError::BindingRequired))
    );
}

#[test]
fn the_established_path_treats_a_damaged_stored_record_as_no_session() {
    // The row is damaged after the first message bound it (a bad byte, an edit):
    // the import refuses it, and the message is not read as a session-starting
    // one that needs a bind.
    let alice = peer(ALICE_SEED, false);
    let mut bob = peer(BOB_SEED, false);
    let first = alice.first_message_to(&bob, b"hello");
    let mut inbox = bob.inbox();
    open_first(&bob, &mut inbox, &first, None).unwrap();
    let address = SessionRecordAddress::of(&alice.remote).unwrap();
    inbox.sessions.plant(&address, &[0x03, 0, 0, 0]);

    assert_eq!(
        inbox
            .open_established(&bob, &first, &alice.remote_with_keys)
            .err(),
        Some(CoreError::NoSession)
    );
}

#[test]
fn a_binding_that_does_not_belong_to_the_claimed_device_is_a_binding_error() {
    // The control for the helper: binding to another device of the account is
    // refused with the typed binding error, not a crypto failure.
    let alice = peer(ALICE_SEED, false);
    let alice_second_device = second_device_of(&alice);
    let mut bob = peer(BOB_SEED, false);
    let first = alice.first_message_to(&bob, b"hello");
    let inbox = bob.inbox();
    let identity = bob.account.identity().unwrap();
    let held = held_sessions(&bob, &identity, &inbox);
    let pending = inbox
        .begin_first_message(
            &ReceivingDevice::new(
                &identity,
                bob.account.keys().unwrap(),
                bob.device_key.public_key().unwrap(),
            ),
            &first,
            None,
            &held,
            &inbox.seen,
        )
        .unwrap();

    let refused = pending.bind(&alice_second_device);

    assert!(matches!(
        refused,
        Err(CoreError::Binding(BindingError::DeviceMismatch))
    ));
    assert!(padding::unpad_session_start(&[]).is_err());
}

/// A first message is not attributed to the current holder of its device id:
/// CB1 (ADR 0011 section 2.6) refuses it. The receiver's held
/// list says the new device holds the id now; the old holder, which still has
/// the account's identity key but not the new device key, sends a first
/// message under that id.
#[test]
fn a_first_message_from_the_revoked_holder_of_a_reused_id_is_refused() {
    let old_alice = peer(ALICE_SEED, false);
    // Same account and device id, another device key: the id was reused.
    let new_alice = peer(ALICE_SEED, false);
    assert_eq!(old_alice.remote.device_id(), new_alice.remote.device_id());
    assert_ne!(old_alice.remote.key(), new_alice.remote.key());
    let mut bob = peer(BOB_SEED, false);
    let first_from_old = old_alice.first_message_to(&bob, b"old");
    let mut inbox = bob.inbox();

    let result = open_first_as_holder(
        &bob,
        &mut inbox,
        &first_from_old,
        &new_alice.remote_with_keys,
    );

    assert_eq!(
        result.err(),
        Some(CoreError::Binding(BindingError::Invalid))
    );
    // The control: the very same blob binds for the device that sealed it, so
    // the refusal comes from the key, not from the blob or the helper.
    let opened = open_first_as_holder(
        &bob,
        &mut inbox,
        &first_from_old,
        &old_alice.remote_with_keys,
    )
    .unwrap();
    assert_eq!(opened.plaintext.as_slice(), b"old");
}

/// The session of `peer` that `receiver` stored in `inbox`, imported again the
/// way a send after a restart reads it.
fn stored_session(receiver: &Peer, inbox: &support::TestInbox, peer: &SessionPeer) -> Session {
    Session::import_stored(
        &inbox.sessions,
        &receiver.account.identity().unwrap(),
        receiver.account.keys().unwrap(),
        receiver.account.device_id(),
        receiver.account.registration_id(),
        peer,
        clock(),
    )
    .unwrap()
    .expect("a record was stored")
}

#[test]
fn a_resumed_session_that_only_a_first_message_bound_seals_nothing() {
    // Rule R4 in core, the lock under the sdk's check: a conversation resumed
    // from a `0x01` record refuses every seal, whatever kind of message calls
    // it, and nothing is encrypted.
    let alice = peer(ALICE_SEED, false);
    let mut bob = peer(BOB_SEED, false);
    let first = alice.first_message_to(&bob, b"hello");
    let mut inbox = bob.inbox();
    open_first(&bob, &mut inbox, &first, None).unwrap();
    let session = stored_session(&bob, &inbox, &alice.remote_with_keys);
    assert_eq!(session.provenance(), SessionProvenance::BoundNotConfirmed);
    let mut conversation = OutboundConversation::resume(&bob.account, session).unwrap();

    let plain = conversation.seal(b"a reply", &support::TEST_MESSAGE_ID, support::TEST_SENT_MS);
    let grant = WriteGrant::new(
        NetworkId::new(b"public".to_vec()).unwrap(),
        MailboxId::new([7; 32]),
        &MailboxWriteKey::generate_for_tests().unwrap(),
        1,
        GrantNode::new(b"node-a").unwrap(),
    );
    let framed = conversation.seal_from_device(
        &OutgoingPayload::grant_only(&grant),
        SizeClass::MailboxPut,
        &bob.sending(),
    );

    let refused = Some(CoreError::Crypto(CryptoError::SessionNotSendReady));
    assert_eq!(plain.err(), refused);
    assert_eq!(framed.err(), refused);

    // The refusal is the first statement of each seal call: an empty text, which
    // the payload envelope would refuse with its own error, is refused for the
    // session first. A refusal deleted from either call shows here as another
    // error.
    assert_eq!(
        conversation
            .seal(b"", &support::TEST_MESSAGE_ID, support::TEST_SENT_MS)
            .err(),
        refused
    );
    assert_eq!(
        conversation
            .seal_from_device(
                &OutgoingPayload::text(b"", &support::TEST_MESSAGE_ID, support::TEST_SENT_MS),
                SizeClass::MailboxPut,
                &bob.sending(),
            )
            .err(),
        refused
    );
}

#[test]
fn a_resumed_bound_session_seals_only_after_its_device_is_confirmed() {
    // Rule R3 in core: `confirm_send_ready` takes the entry of the session's own
    // device, refuses any other and leaves the session `0x01`; after the
    // confirmation the conversation seals and its commit stores byte `0x02`.
    let alice = peer(ALICE_SEED, false);
    let mut bob = peer(BOB_SEED, false);
    let first = alice.first_message_to(&bob, b"hello");
    let mut inbox = bob.inbox();
    open_first(&bob, &mut inbox, &first, None).unwrap();
    let session = stored_session(&bob, &inbox, &alice.remote_with_keys);
    let mut conversation = OutboundConversation::resume(&bob.account, session).unwrap();

    let (other_device, linked_list) = second_device_with_list(&alice);
    let refused =
        conversation.confirm_send_ready(alice.confirmation_of(&linked_list, &other_device));
    assert!(matches!(refused, Err(CoreError::SessionRecord(_))));
    assert_eq!(
        conversation.provenance(),
        SessionProvenance::BoundNotConfirmed
    );
    assert!(
        conversation
            .seal(
                b"too early",
                &support::TEST_MESSAGE_ID,
                support::TEST_SENT_MS
            )
            .is_err()
    );

    conversation
        .confirm_send_ready(alice.confirmation())
        .unwrap();
    assert_eq!(conversation.provenance(), SessionProvenance::SendReady);
    conversation
        .seal(b"a reply", &support::TEST_MESSAGE_ID, support::TEST_SENT_MS)
        .unwrap();
    conversation.commit(&mut inbox.sessions).unwrap();
    let reread = stored_session(&bob, &inbox, &alice.remote_with_keys);
    assert_eq!(reread.provenance(), SessionProvenance::SendReady);
}

/// The send of rule R4 when the current state went stale (ADR 0011 section
/// 2.6): a new state started from the peer's verified bundle in a resumed
/// `0x01` session makes it `0x02`, and its next message is a first message
/// under the own keys that the peer opens.
#[test]
fn a_new_state_from_a_verified_bundle_makes_a_resumed_session_send_ready() {
    let mut alice = peer(ALICE_SEED, false);
    let mut bob = peer(BOB_SEED, false);
    let first = alice.first_message_to(&bob, b"hello");
    let mut at_bob = bob.inbox();
    open_first(&bob, &mut at_bob, &first, None).unwrap();
    let session = stored_session(&bob, &at_bob, &alice.remote_with_keys);
    let mut conversation = OutboundConversation::resume(&bob.account, session).unwrap();
    assert_eq!(
        conversation.provenance(),
        SessionProvenance::BoundNotConfirmed
    );

    conversation
        .start_new_state(&bob.account, &alice.remote, &alice.bundle, None)
        .unwrap();

    assert_eq!(conversation.provenance(), SessionProvenance::SendReady);
    let reply = bob.seal(&mut conversation, b"from a new state");
    assert!(Inbox::starts_session(&reply).unwrap());
    let mut at_alice = alice.inbox();
    let opened = open_first(&alice, &mut at_alice, &reply, None).unwrap();
    assert_eq!(opened.plaintext.as_slice(), b"from a new state");
}

#[test]
fn a_session_resumed_from_its_stored_record_seals_again_and_commits() {
    let alice = peer(ALICE_SEED, false);
    let mut bob = peer(BOB_SEED, false);
    let mut conversation = start(&alice.account, &bob);
    let mut inbox = bob.inbox();
    let mut alice_sessions = support::MemorySessions::default();
    let first = alice.seal(&mut conversation, b"first");
    conversation.commit(&mut alice_sessions).unwrap();
    let session = Session::import_stored(
        &alice_sessions,
        &alice.account.identity().unwrap(),
        alice.account.keys().unwrap(),
        alice.account.device_id(),
        alice.account.registration_id(),
        &bob.remote_with_keys,
        clock(),
    )
    .unwrap()
    .expect("the commit stored the record");
    assert_eq!(session.provenance(), SessionProvenance::SendReady);

    let mut resumed = OutboundConversation::resume(&alice.account, session).unwrap();
    let second = alice.seal(&mut resumed, b"second");
    resumed.commit(&mut alice_sessions).unwrap();

    assert_eq!(resumed.provenance(), SessionProvenance::SendReady);
    let opened = open_first(&bob, &mut inbox, &first, None).unwrap();
    assert_eq!(opened.plaintext.as_slice(), b"first");
    let opened = open_first(&bob, &mut inbox, &second, Some(&alice.remote)).unwrap();
    assert_eq!(opened.plaintext.as_slice(), b"second");
}
