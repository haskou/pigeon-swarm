// SPDX-License-Identifier: AGPL-3.0-only
//! The first message carries the sender's signed records and the CB1 binding
//! inside its padded plaintext (ADR 0011 section 2.6, "The first-message
//! frame"). What travels, what it weighs, which bucket it lands in, and every
//! way the receiver refuses a message that is not what an honest sender makes.
//! Real libsignal sessions, real signed records, real signatures; no doubles.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::support;

use pigeon_core::{
    account::Account,
    envelope::{ENVELOPE_HEADER_BYTES, Envelope, EnvelopeError},
    error::CoreError,
    frame::{self, FRAME_OVERHEAD_BYTES, FRAME_VERSION, FrameError},
    inbox::{Inbox, ReceivingDevice},
    outbound::SendingDevice,
    own_list::{GrantedChange, PasswordListChange, VerifiedJoin, VerifiedOwnList, sign_own_list},
    padding::{
        self, BUCKET_BYTES, MAX_SESSION_START_PAYLOAD_BYTES, PADDED_PLAINTEXT_BYTES, PaddingError,
        SESSION_START_HEADER_BYTES,
    },
    payload::{OutgoingOwnGrant, OutgoingPayload, SizeClass},
    registration::{first_records, network_ids},
};
use pigeon_crypto::{
    account::claim::ClaimedPqKeyHash,
    creation::CreationWitness,
    device_auth::DeviceAuthKey,
    identity_records::{
        device_list::VerifiedDeviceList, identity_doc::VerifiedIdentityDoc,
        listing_grant::ListingGrant,
    },
    mailbox_write_key::MailboxWriteKey,
    registration_id::RegistrationId,
    session::{Session, binding::SessionBinding},
    write_grant::{GrantNode, WriteGrant},
};
use pigeon_proto::{
    identity_records::NetworkId, mailbox_id::MailboxId, mailbox_v1::limits::MAX_BLOB_BYTES,
};
use support::{
    ALICE_SEED, BOB_SEED, MALLORY_SEED, Peer, Refused, TEXT_ENVELOPE_OVERHEAD, TestClock, clock,
    held_sessions, open_first, peer, peer_holding, start, text_envelope,
};

// What the spec (section 3.11) and the ADR 0011 section 2.6 "Size" block
// measure for ML-DSA-87 identity keys (2 592-byte key, 4 627-byte signature),
// written out so that a change to a record or to the frame shows up here first.

/// The `IdentityDoc` of one 8-byte network id: 7 366 plus the id.
const IDENTITY_DOC_BYTES: usize = 7_374;
/// The `DeviceList` of two listed devices: 4 734 plus 41 per listed entry
/// (its `added_at` below 128 takes 2 bytes; no checkpoint).
const DEVICE_LIST_BYTES: usize = 4_816;
/// The frame without its payload: the two records and the 73 bytes around them.
const FRAME_WITHOUT_PAYLOAD_BYTES: usize =
    IDENTITY_DOC_BYTES + DEVICE_LIST_BYTES + FRAME_OVERHEAD_BYTES;

/// A sending account in the shape the ADR measures: one network id of 8 bytes
/// and two listed devices, the first of which (id 1) is the sender.
struct Measured {
    account: Account,
    device_key: DeviceAuthKey,
    identity_doc: Vec<u8>,
    device_list: Vec<u8>,
    own_list: VerifiedDeviceList,
}

fn measured_sender() -> Measured {
    let account = Account::from_seed_bytes(ALICE_SEED, RegistrationId::generate()).unwrap();
    let device_key = DeviceAuthKey::generate_for_tests().unwrap();
    let networks = network_ids(&[b"net-0001".to_vec()]).unwrap();
    let creation = CreationWitness::for_tests(&account.identity().unwrap().public_key().unwrap());
    let first = first_records(&account, &device_key, networks, &TestClock, creation).unwrap();
    let doc = VerifiedIdentityDoc::verify(
        &first.identity_doc,
        &account.account_id().unwrap(),
        None,
        None,
    )
    .unwrap();
    let first_list = VerifiedOwnList::verify(first.device_list, doc.keys()).unwrap();
    let join = VerifiedJoin::of(&account.account_id().unwrap(), &[&first_list]).unwrap();
    let second = DeviceAuthKey::generate_for_tests().unwrap();
    let device_list = sign_own_list(
        &account,
        &join,
        &[],
        GrantedChange::Password(
            PasswordListChange::ListLinked(second.public_key().unwrap()),
            ListingGrant::for_tests(&account.identity().unwrap().public_key().unwrap())
                .take()
                .unwrap(),
        ),
    )
    .unwrap()
    .into_intended()
    .without_exemption()
    .into_bytes();
    let identity_doc = first.identity_doc;
    let own_list = VerifiedDeviceList::verify(&device_list, doc.keys(), None).unwrap();
    Measured {
        account,
        device_key,
        identity_doc,
        device_list,
        own_list,
    }
}

impl Measured {
    fn sending(&self) -> SendingDevice<'_> {
        SendingDevice::new(
            &self.device_key,
            &self.own_list,
            &self.identity_doc,
            &self.device_list,
        )
        .unwrap()
    }

    /// A first message of a text of `text_len` bytes to `bob`.
    fn first_message(&self, bob: &Peer, text_len: usize) -> Result<Vec<u8>, CoreError> {
        let mut conversation = start(&self.account, bob);
        conversation.seal_from_device(
            &OutgoingPayload::text(
                &vec![0x5A; text_len],
                &support::TEST_MESSAGE_ID,
                support::TEST_SENT_MS,
            ),
            SizeClass::MailboxPut,
            &self.sending(),
        )
    }

    /// A first message to `sibling`, the other device of the account, that carries `grants` and
    /// nothing else.
    fn batch_message(&self, sibling: &Peer, grants: &[WriteGrant]) -> Result<Vec<u8>, CoreError> {
        let account_id = self.account.account_id().unwrap();
        let key = self.device_key.public_key().unwrap();
        let entries: Vec<_> = grants
            .iter()
            .map(|grant| OutgoingOwnGrant::new(&account_id, &key, grant))
            .collect();
        start(&self.account, sibling).seal_from_device(
            &OutgoingPayload::own_grant_batch(&entries),
            SizeClass::IntroQueue,
            &self.sending(),
        )
    }
}

/// The write grants whose own-device batch is an envelope of exactly `length` bytes, one for each
/// of as many networks as it takes. A text is too short to fill the largest bucket.
fn grants_filling(length: usize) -> Vec<WriteGrant> {
    // The envelope version, the entry header, the batch version and the count.
    const AROUND: usize = 1 + 5 + 3;
    // An entry without its network id and its node: the 64 bytes that name the sender and the 75
    // fixed bytes of a record.
    const FIXED: usize = 64 + 75;
    const NETWORK: usize = 100;
    const NODE: usize = 100;
    let entry = FIXED + NETWORK + NODE;
    let key = MailboxWriteKey::generate_for_tests().unwrap();
    let count = (length - AROUND) / entry;
    let mut rest = (length - AROUND) % entry;
    (0..count)
        .map(|number| {
            // The bytes that make no whole entry make the nodes of the first ones longer.
            let extra = rest.min(255 - NODE);
            rest -= extra;
            WriteGrant::new(
                NetworkId::new(format!("{number:0NETWORK$}").into_bytes()).unwrap(),
                MailboxId::new([9; 32]),
                &key,
                1,
                GrantNode::new(&vec![b'a'; NODE + extra]).unwrap(),
            )
        })
        .collect()
}

/// Which bucket of spec section 4.5 a stored sealed lands in: the index of the
/// smallest bucket that holds it.
fn bucket_of(sealed: &[u8]) -> usize {
    BUCKET_BYTES
        .iter()
        .position(|bucket| sealed.len() <= *bucket)
        .expect("a sealed fits the largest bucket")
}

/// The payload room of a frame in the padded size `index`: the padded
/// plaintext minus the padding header and the frame without its payload.
fn payload_room(index: usize) -> usize {
    PADDED_PLAINTEXT_BYTES[index] - SESSION_START_HEADER_BYTES - FRAME_WITHOUT_PAYLOAD_BYTES
}

#[test]
fn the_records_weigh_what_the_spec_measures() {
    let sender = measured_sender();
    assert_eq!(sender.identity_doc.len(), IDENTITY_DOC_BYTES);
    assert_eq!(sender.device_list.len(), DEVICE_LIST_BYTES);
    assert_eq!(FRAME_WITHOUT_PAYLOAD_BYTES, 12_263);
    // The room left in the 16 KiB bucket for the payload: 13 307 bytes of
    // payload room minus the frame, the 1 044 bytes of the spec.
    assert_eq!(payload_room(1), 1_044);
}

/// The 67-byte envelope header sits in the 3 KiB headroom between the 13 KiB
/// padded plaintext and the 16 KiB bucket, so it takes nothing from the
/// payload room: a first message whose frame payload is exactly the 1 044
/// bytes of room is stored in the 16 KiB bucket, and it arrives whole.
#[test]
fn a_first_message_at_full_payload_room_seals_into_the_16_kib_bucket() {
    let sender = measured_sender();
    let mut bob = peer(BOB_SEED, false);
    let mut inbox = bob.inbox();
    let text = payload_room(1) - TEXT_ENVELOPE_OVERHEAD;
    assert_eq!(text + TEXT_ENVELOPE_OVERHEAD, 1_044);

    let sealed = sender.first_message(&bob, text).unwrap();

    assert!(sealed.len() <= 16_384, "{} bytes", sealed.len());
    assert_eq!(bucket_of(&sealed), 1);
    assert_eq!(
        Envelope::decode(&sealed).unwrap().ciphertext.len() + ENVELOPE_HEADER_BYTES,
        sealed.len()
    );
    let read = open_first(&bob, &mut inbox, &sealed, None).unwrap();
    assert_eq!(read.plaintext.len(), text);
}

#[test]
fn one_byte_more_moves_it_to_the_64_kib_bucket() {
    let sender = measured_sender();
    let bob = peer(BOB_SEED, false);
    let text = payload_room(1) - TEXT_ENVELOPE_OVERHEAD + 1;

    let sealed = sender.first_message(&bob, text).unwrap();

    assert!(sealed.len() > 16_384, "{} bytes", sealed.len());
    assert_eq!(bucket_of(&sealed), 2);
}

/// The largest session-starting message, with the 67-byte header, is still a
/// blob a node takes (`pigeon_proto` `MAX_BLOB_BYTES`, spec section 4.5).
#[test]
fn the_largest_session_starting_blob_with_the_67_byte_header_fits_the_largest_blob() {
    let sender = measured_sender();
    let sibling = peer(ALICE_SEED, false);
    let grants = grants_filling(payload_room(PADDED_PLAINTEXT_BYTES.len() - 1));

    let sealed = sender.batch_message(&sibling, &grants).unwrap();

    assert_eq!(ENVELOPE_HEADER_BYTES, 67);
    assert!(sealed.len() <= MAX_BLOB_BYTES, "{} bytes", sealed.len());
    assert_eq!(bucket_of(&sealed), PADDED_PLAINTEXT_BYTES.len() - 1);
    assert!(Envelope::decode(&sealed).is_ok());
}

#[test]
fn the_records_of_a_device_with_one_short_network_id_weigh_less_but_fill_the_same_bucket() {
    let alice = peer(ALICE_SEED, false);
    let bob = peer(BOB_SEED, false);
    // One listed device and the network id "public" (6 bytes).
    assert_eq!(alice.identity_doc.len(), 7_372);
    assert_eq!(alice.device_list.len(), 4_775);

    let sealed = alice.first_message_to(&bob, b"hello");

    assert_eq!(bucket_of(&sealed), 1, "the 16 KiB bucket");
}

#[test]
fn a_session_starting_frame_never_pads_below_the_16_kib_bucket() {
    let alice = peer(ALICE_SEED, false);
    let bob = peer(BOB_SEED, false);
    let record_bytes = alice.identity_doc.len() + alice.device_list.len();
    // The records alone are larger than the whole padded plaintext of the
    // smallest bucket, so no payload can bring a frame under the 16 KiB bucket.
    assert!(record_bytes > PADDED_PLAINTEXT_BYTES[0]);

    // The second payload is about the whole room the 16 KiB bucket leaves
    // these records (1 087 bytes of frame payload under ML-DSA-87 keys).
    for payload in [&b"x"[..], &[7_u8; 1_000]] {
        let sealed = alice.first_message_to(&bob, payload);
        assert!(sealed.len() > BUCKET_BYTES[0], "{} bytes", sealed.len());
        assert_eq!(bucket_of(&sealed), 1, "{} bytes", sealed.len());
    }
    // The control: a message that is not session-starting is not held to the
    // floor, and the same short payload fits the smallest bucket.
    assert_eq!(
        padding::pad_ratchet(b"x").unwrap().len(),
        PADDED_PLAINTEXT_BYTES[0]
    );
}

#[test]
fn a_frame_goes_in_the_smallest_bucket_that_holds_it_at_every_edge() {
    let sender = measured_sender();
    let mut bob = peer(BOB_SEED, false);
    let mut inbox = bob.inbox();

    // 16 KiB bucket (padded 13 KiB) and 64 KiB bucket (61 KiB), with a text.
    let top = PADDED_PLAINTEXT_BYTES.len() - 1;
    for index in 1..top {
        // The largest frame payload that keeps the frame in the padded size
        // `index`; the payload is an envelope, so its text is a little shorter.
        let largest = payload_room(index) - TEXT_ENVELOPE_OVERHEAD;
        let at_the_edge = sender.first_message(&bob, largest).unwrap();
        assert_eq!(bucket_of(&at_the_edge), index, "{largest} bytes");
        let read = open_first(&bob, &mut inbox, &at_the_edge, None).unwrap();
        assert_eq!(read.plaintext.len(), largest, "the whole payload arrives");

        let one_more = sender.first_message(&bob, largest + 1);
        assert_eq!(bucket_of(&one_more.unwrap()), index + 1, "{largest} + 1");
    }

    // 256 KiB bucket, with a batch of write grants: no text is as long as this room.
    let mut sibling = peer(ALICE_SEED, false);
    let mut inbox = sibling.inbox();
    let largest = payload_room(top);
    let grants = grants_filling(largest);
    let at_the_edge = sender.batch_message(&sibling, &grants).unwrap();
    assert_eq!(bucket_of(&at_the_edge), top, "{largest} bytes");
    let mut read = open_first(&sibling, &mut inbox, &at_the_edge, None).unwrap();
    let batch = read.take_own_grant_batch().expect("the batch was read");
    assert_eq!(
        batch.entries().len(),
        grants.len(),
        "the whole payload arrives"
    );
    // Past the largest plaintext: a typed error, nothing sent.
    assert!(matches!(
        sender.batch_message(&sibling, &grants_filling(largest + 1)),
        Err(CoreError::Frame(FrameError::FrameTooLarge))
    ));
    assert_eq!(
        payload_room(3) + FRAME_WITHOUT_PAYLOAD_BYTES,
        MAX_SESSION_START_PAYLOAD_BYTES
    );
}

#[test]
fn the_smallest_payload_of_the_four_bucket_ladder_is_never_chosen_for_a_frame() {
    // The 4 KiB bucket exists for later messages; no frame can use it.
    let sender = measured_sender();
    let bob = peer(BOB_SEED, false);
    let sealed = sender.first_message(&bob, 1).unwrap();
    assert!(sealed.len() > BUCKET_BYTES[0]);
    assert!(sealed.len() >= ENVELOPE_HEADER_BYTES + PADDED_PLAINTEXT_BYTES[1]);
}

// What travels and what the receiver does with it.

#[test]
fn the_first_message_carries_the_senders_records_and_the_receiver_reads_them_without_a_lookup() {
    let alice = peer(ALICE_SEED, false);
    let mut bob = peer(BOB_SEED, false);
    let sealed = alice.first_message_to(&bob, b"hello bob");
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
            &sealed,
            None,
            &held,
            &inbox.seen,
        )
        .unwrap();

    // The exact bytes the sender published, lent for verification only.
    assert_eq!(pending.identity_doc(), alice.identity_doc.as_slice());
    assert_eq!(pending.device_list(), alice.device_list.as_slice());
    assert_eq!(pending.claimed_sender().device_id, alice.remote.device_id());
    assert_eq!(
        pending.sender_identity_key(),
        &alice.account.identity().unwrap().public_key().unwrap()
    );
}

#[test]
fn every_message_a_session_seals_while_session_starting_carries_the_frame() {
    let alice = peer(ALICE_SEED, false);
    let mut bob = peer(BOB_SEED, false);
    let mut conversation = start(&alice.account, &bob);
    let mut inbox = bob.inbox();
    let identity = bob.account.identity().unwrap();

    for round in 0_u8..3 {
        let sealed = alice.seal(&mut conversation, &[round; 5]);
        assert!(Inbox::starts_session(&sealed).unwrap());
        let bound = {
            let held = held_sessions(&bob, &identity, &inbox);
            let pending = inbox
                .begin_first_message(
                    &ReceivingDevice::new(
                        &identity,
                        bob.account.keys().unwrap(),
                        bob.device_key.public_key().unwrap(),
                    ),
                    &sealed,
                    Some(&alice.remote),
                    &held,
                    &inbox.seen,
                )
                .unwrap();
            assert_eq!(pending.identity_doc(), alice.identity_doc.as_slice());
            assert_eq!(pending.device_list(), alice.device_list.as_slice());
            pending.bind(&alice.remote_with_keys).unwrap()
        };
        // Only the first round starts a state; the next ones continue it.
        assert_eq!(bound.fresh_state().is_some(), round == 0);
        if let Some(fresh_state) = bound.fresh_state() {
            inbox.seen.commit(fresh_state);
        }
        let outcome = bound.commit(&mut inbox.sessions).unwrap();
        assert_eq!(outcome.plaintext.as_slice(), &[round; 5]);
    }
}

#[test]
fn the_current_base_key_of_a_conversation_is_the_one_the_receiver_of_its_first_message_finds() {
    let alice = peer(ALICE_SEED, false);
    let mut bob = peer(BOB_SEED, false);
    let mut conversation = start(&alice.account, &bob);
    let sealed = alice.seal(&mut conversation, b"first");
    let inbox = bob.inbox();
    let identity = bob.account.identity().unwrap();
    let held = held_sessions(&bob, &identity, &inbox);

    let bound = inbox
        .begin_first_message(
            &ReceivingDevice::new(
                &identity,
                bob.account.keys().unwrap(),
                bob.device_key.public_key().unwrap(),
            ),
            &sealed,
            Some(&alice.remote),
            &held,
            &inbox.seen,
        )
        .unwrap()
        .bind(&alice.remote_with_keys)
        .unwrap();

    let fresh_state = bound.fresh_state().unwrap();
    assert_eq!(
        fresh_state.base_key(),
        &conversation.current_base_key().unwrap()
    );
}

#[test]
fn the_plain_seal_of_a_session_starting_conversation_is_refused() {
    let alice = peer(ALICE_SEED, false);
    let bob = peer(BOB_SEED, false);
    let mut conversation = start(&alice.account, &bob);

    let refused = conversation.seal(
        b"no binding, no records",
        &support::TEST_MESSAGE_ID,
        support::TEST_SENT_MS,
    );

    assert!(matches!(
        refused,
        Err(CoreError::Crypto(
            pigeon_crypto::error::CryptoError::BindingRequired
        ))
    ));
}

#[test]
fn a_device_not_active_in_its_own_list_seals_nothing_and_returns_the_binding_error() {
    // The key and the list must agree (ADR 0011 section 2.6, I2): a standby or
    // revoked device sends nothing. Here the list is another account's.
    let alice = peer(ALICE_SEED, false);
    let carol = peer(MALLORY_SEED, false);
    let bob = peer(BOB_SEED, false);
    let mut conversation = start(&alice.account, &bob);
    let wrong_list = SendingDevice::new(
        &alice.device_key,
        &carol.own_list,
        &alice.identity_doc,
        &alice.device_list,
    )
    .unwrap();

    let hello = OutgoingPayload::text(b"hello", &support::TEST_MESSAGE_ID, support::TEST_SENT_MS);
    let refused = conversation.seal_from_device(&hello, SizeClass::MailboxPut, &wrong_list);

    assert_eq!(
        refused.err(),
        Some(CoreError::Binding(
            pigeon_crypto::session::binding::BindingError::OwnDeviceNotActive
        ))
    );
    // The refusal changed nothing: the honest sender seals on the same session.
    assert!(
        conversation
            .seal_from_device(&hello, SizeClass::MailboxPut, &alice.sending())
            .is_ok()
    );
}

#[test]
fn a_sender_whose_records_are_empty_or_over_their_limit_cannot_be_built() {
    let alice = peer(ALICE_SEED, false);
    let ok = |doc: &[u8], list: &[u8]| {
        SendingDevice::new(&alice.device_key, &alice.own_list, doc, list).err()
    };
    assert_eq!(ok(&[], &alice.device_list), Some(FrameError::EmptyRecord));
    assert_eq!(ok(&alice.identity_doc, &[]), Some(FrameError::EmptyRecord));
    let over = vec![1_u8; pigeon_proto::identity_records::MAX_RECORD_BYTES + 1];
    assert_eq!(
        ok(&over, &alice.device_list),
        Some(FrameError::RecordTooLarge)
    );
    assert_eq!(
        ok(&alice.identity_doc, &over),
        Some(FrameError::RecordTooLarge)
    );
    assert_eq!(ok(&alice.identity_doc, &alice.device_list), None);
}

// What the receiver refuses.

/// A genuine session-starting message from `alice` to `bob` whose padded
/// plaintext is `plaintext(binding)`: the CB1 binding is real, the frame is
/// whatever the test builds around it. This is how a hostile or buggy sender
/// that holds a device key could shape the plaintext.
fn crafted(
    alice: &Peer,
    bob: &Peer,
    plaintext: impl FnOnce(&SessionBinding) -> Vec<u8>,
) -> Vec<u8> {
    let mut session = Session::initiate_to_device_with_registration_id(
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
    let pending = session
        .session_binding(&alice.device_key, &alice.own_list)
        .unwrap();
    let padded = plaintext(pending.binding());
    Envelope {
        sender_identity: alice.account.identity().unwrap().public_key().unwrap(),
        sender_claim: ClaimedPqKeyHash::from_bytes(
            *alice.account.keys().unwrap().pq_key_hash().as_bytes(),
        ),
        sender_device: alice.account.device_id(),
        ciphertext: pending.seal(&padded).unwrap(),
    }
    .encode()
}

/// The frame bytes of a good message, for tests that damage one field.
fn good_frame(alice: &Peer, binding: &SessionBinding, text: &[u8]) -> Vec<u8> {
    frame::encode(
        binding,
        &alice.identity_doc,
        &alice.device_list,
        &text_envelope(text),
    )
    .unwrap()
    .to_vec()
}

fn padded(frame: &[u8]) -> Vec<u8> {
    padding::pad_session_start(frame).unwrap()
}

fn refused_with(result: Result<pigeon_core::inbox::OpenOutcome, Refused>) -> CoreError {
    match result {
        Err(Refused::Core(error)) => error,
        other => panic!(
            "expected a core refusal, got {:?}",
            other.map(|_| "an open")
        ),
    }
}

#[test]
fn a_frame_without_the_binding_is_refused_and_the_held_set_is_unchanged() {
    let alice = peer(ALICE_SEED, false);
    let mut bob = peer(BOB_SEED, true);
    let without_binding = crafted(&alice, &bob, |_| {
        let mut frame = vec![FRAME_VERSION];
        for record in [&alice.identity_doc, &alice.device_list] {
            frame.extend_from_slice(&u32::try_from(record.len()).unwrap().to_be_bytes());
            frame.extend_from_slice(record);
        }
        frame.extend_from_slice(b"payload");
        padded(&frame)
    });
    let honest = alice.first_message_to(&bob, b"honest");
    let mut inbox = bob.inbox();
    let held_before = inbox.held_prekeys().one_time_prekey_ids();

    let result = open_first(&bob, &mut inbox, &without_binding, None);

    assert!(matches!(
        refused_with(result),
        CoreError::Frame(FrameError::Truncated | FrameError::RecordTooLarge)
    ));
    assert_eq!(inbox.held_prekeys().one_time_prekey_ids(), held_before);
    // The control: the honest message of the same sender and prekeys opens.
    assert!(open_first(&bob, &mut inbox, &honest, None).is_ok());
}

#[test]
fn a_frame_of_another_version_is_refused() {
    let alice = peer(ALICE_SEED, false);
    let mut bob = peer(BOB_SEED, false);
    let sealed = crafted(&alice, &bob, |binding| {
        let mut frame = good_frame(&alice, binding, b"x");
        frame[0] = FRAME_VERSION + 1;
        padded(&frame)
    });
    let mut inbox = bob.inbox();

    let result = open_first(&bob, &mut inbox, &sealed, None);

    assert_eq!(
        refused_with(result),
        CoreError::Frame(FrameError::UnknownVersion)
    );
}

#[test]
fn a_record_declared_over_its_limit_is_refused_before_it_is_read() {
    let alice = peer(ALICE_SEED, false);
    let mut bob = peer(BOB_SEED, false);
    let sealed = crafted(&alice, &bob, |binding| {
        let mut frame = vec![FRAME_VERSION];
        frame.extend_from_slice(binding.as_bytes());
        frame.extend_from_slice(&u32::MAX.to_be_bytes());
        frame.extend_from_slice(&alice.identity_doc);
        padded(&frame)
    });
    let mut inbox = bob.inbox();

    let result = open_first(&bob, &mut inbox, &sealed, None);

    assert_eq!(
        refused_with(result),
        CoreError::Frame(FrameError::RecordTooLarge)
    );
}

#[test]
fn a_plaintext_padded_below_the_16_kib_bucket_is_refused() {
    let alice = peer(ALICE_SEED, false);
    let mut bob = peer(BOB_SEED, false);
    let sealed = crafted(&alice, &bob, |binding| {
        // A frame that is not one of ours, in the session-starting layout
        // (padding version 1) but in the smallest padded size: only the size
        // is wrong.
        let mut frame = vec![FRAME_VERSION];
        frame.extend_from_slice(binding.as_bytes());
        let mut padded = vec![1_u8];
        padded.extend_from_slice(&u32::try_from(frame.len()).unwrap().to_be_bytes());
        assert_eq!(padded.len(), SESSION_START_HEADER_BYTES);
        padded.extend_from_slice(&frame);
        padded.resize(PADDED_PLAINTEXT_BYTES[0], 0);
        padded
    });
    let mut inbox = bob.inbox();

    let result = open_first(&bob, &mut inbox, &sealed, None);

    assert_eq!(
        refused_with(result),
        CoreError::Padding(PaddingError::BelowSessionStartBucket)
    );
}

#[test]
fn a_binding_by_another_device_key_of_the_account_is_refused() {
    // The account's other device (or the revoked holder) holds the identity
    // key but not the claimed device's key: its binding does not verify under
    // the key the list names for the claimed id.
    let alice = peer(ALICE_SEED, false);
    let other_alice = peer(ALICE_SEED, false);
    let mut bob = peer(BOB_SEED, false);
    let sealed = crafted(&other_alice, &bob, |binding| {
        padded(&good_frame(&other_alice, binding, b"from the other key"))
    });
    let mut inbox = bob.inbox();

    let result = support::open_first_as_holder(&bob, &mut inbox, &sealed, &alice.remote_with_keys);

    assert!(matches!(result, Err(CoreError::Binding(_))));
}

#[test]
fn a_prekey_message_from_a_held_contact_with_a_binding_that_does_not_verify_is_refused() {
    let alice = peer(ALICE_SEED, false);
    let mut bob = peer(BOB_SEED, false);
    let mut conversation = start(&alice.account, &bob);
    let first = alice.seal(&mut conversation, b"first");
    let forged = crafted(&alice, &bob, |_| {
        // A binding field of the right length that nobody signed.
        let wrong = SessionBinding::from_bytes(&[0x42; 64]).unwrap();
        padded(&good_frame(&alice, &wrong, b"second"))
    });
    let mut inbox = bob.inbox();
    open_first(&bob, &mut inbox, &first, None).unwrap();

    // The sender is a held contact now, and its record has the first state; a
    // later session-starting message still has to prove its binding (V5).
    let result = open_first(&bob, &mut inbox, &forged, Some(&alice.remote));

    assert!(matches!(
        refused_with(result),
        CoreError::Binding(_) | CoreError::Crypto(_)
    ));
}

#[test]
fn an_initiator_device_id_of_zero_or_128_is_refused_before_anything_is_opened() {
    let alice = peer(ALICE_SEED, false);
    let mut bob = peer(BOB_SEED, true);
    let sealed = alice.first_message_to(&bob, b"hello");
    let mut inbox = bob.inbox();
    let held_before = inbox.held_prekeys().one_time_prekey_ids();

    for id in [0_u8, 128] {
        let mut bytes = sealed.clone();
        bytes[ENVELOPE_HEADER_BYTES - 1] = id;
        assert_eq!(
            Inbox::peek_sender(&bytes).err(),
            Some(CoreError::Envelope(EnvelopeError::InvalidDeviceId)),
            "peek {id}"
        );
        let result = open_first(&bob, &mut inbox, &bytes, None);
        assert_eq!(
            refused_with(result),
            CoreError::Envelope(EnvelopeError::InvalidDeviceId),
            "open {id}"
        );
        assert_eq!(inbox.held_prekeys().one_time_prekey_ids(), held_before);
    }
    // The control: ids 1 and 127 are in range (an id the list does not hold is
    // refused later, by the binding, not by the range check).
    for id in [1_u8, 127] {
        let mut bytes = sealed.clone();
        bytes[ENVELOPE_HEADER_BYTES - 1] = id;
        assert!(Inbox::peek_sender(&bytes).is_ok(), "peek {id}");
    }
}

#[test]
fn a_prekey_message_from_a_device_of_a_two_device_account_binds_to_the_claimed_device() {
    // Two devices of one account, one list: the message of device 1 binds to
    // device 1 and nothing else.
    let sender = measured_sender();
    let mut bob = peer_holding(BOB_SEED, 0);
    let sealed = sender.first_message(&bob, 10).unwrap();
    let mut inbox = bob.inbox();

    let outcome = open_first(&bob, &mut inbox, &sealed, None).unwrap();

    assert_eq!(outcome.plaintext.len(), 10);
}

/// Spec §3.8.11, "Kind": a sibling grant is one batch entry of at most 652
/// bytes, 658 inside the envelope, so a session start that carries it with the
/// records of one 8-byte network id and two devices is 12 263 + 658 = 12 921
/// bytes of frame, at least 386 under the 13 307 bytes the 16 KiB bucket holds
/// for a frame, and its blob is in the 16 KiB bucket.
#[test]
fn a_session_start_with_two_devices_and_one_batch_entry_fits_the_16_kib_bucket() {
    let sender = measured_sender();
    let mut sibling = peer(ALICE_SEED, false);
    let mut inbox = sibling.inbox();
    // The longest network id and node of a grant: the entry is then at its 652 bytes.
    let grant = WriteGrant::new(
        NetworkId::new(vec![b'n'; 255]).unwrap(),
        MailboxId::new([9; 32]),
        &MailboxWriteKey::generate_for_tests().unwrap(),
        1,
        GrantNode::new(&[b'a'; 255]).unwrap(),
    );
    let entries = [OutgoingOwnGrant::new(
        &sender.account.account_id().unwrap(),
        &sender.device_key.public_key().unwrap(),
        &grant,
    )];
    let payload = OutgoingPayload::own_grant_batch(&entries);
    let envelope_length = payload.envelope_length().unwrap();
    assert_eq!(envelope_length, 658);
    let frame_length = FRAME_WITHOUT_PAYLOAD_BYTES + envelope_length;
    assert_eq!(frame_length, 12_921);
    let room = PADDED_PLAINTEXT_BYTES[1] - SESSION_START_HEADER_BYTES;
    assert_eq!(room, 13_307);
    assert!(
        room - frame_length >= 386,
        "{} bytes to spare",
        room - frame_length
    );

    let mut conversation = start(&sender.account, &sibling);
    let sealed = conversation
        .seal_from_device(&payload, SizeClass::IntroQueue, &sender.sending())
        .unwrap();

    assert!(sealed.len() <= BUCKET_BYTES[1], "{} bytes", sealed.len());
    assert_eq!(bucket_of(&sealed), 1);
    let mut opened = open_first(&sibling, &mut inbox, &sealed, None).unwrap();
    let batch = opened.take_own_grant_batch().expect("the batch was read");
    assert_eq!(batch.entries().len(), 1);
}
