// SPDX-License-Identifier: AGPL-3.0-only
//! A message with a text one byte over the limit, which no writer of the product makes: it is
//! refused whole, with the write grant beside it, and leaves nothing but the confirm of its blob
//! (ADR 0021 section 2.5.3, "Text body"). The sender has real keys and a real session and shapes
//! the plaintext itself.

use pigeon_core::{envelope::Envelope, error::CoreError, frame, inbox::Inbox, padding};
use pigeon_crypto::{
    account::claim::ClaimedPqKeyHash,
    session::{Session, binding::BindingError},
};
use pigeon_proto::payload_envelope::{MAX_TEXT_BYTES, PayloadEnvelopeError};

use super::*;
use crate::{
    error::CoreCause, linking::InboxOutcome, messenger::receiver::tests::doubles::digest_of,
    text_display::lowercase_hex,
};

/// A new session of `from` with the device of `to`.
async fn session_with(from: &Peer, to: &mut Peer) -> Session {
    let device = to.remote();
    let peer = to.id();
    let keys = to.account.keys().unwrap();
    let fetched = fetch_verified_bundle(&mut to.served, &peer, keys, &device)
        .await
        .unwrap();
    Session::initiate_to_device_with_registration_id(
        &from.account.identity().unwrap(),
        from.account.keys().unwrap(),
        from.account.device_id(),
        from.account.registration_id(),
        &device,
        &fetched.bundle,
        fetched.one_time_prekey.as_ref(),
        clock(),
    )
    .unwrap()
}

/// A payload with `text`, a write grant of the mailbox `[7; 32]`, the message id `number` and the
/// sender time, whatever the length of the text.
fn payload_of(text: &[u8], number: u8) -> Vec<u8> {
    let mut text_body = vec![0x01];
    text_body.extend_from_slice(text);
    let mut grant = vec![1, 6];
    grant.extend_from_slice(b"public");
    grant.extend_from_slice(&[7; 32]);
    grant.extend_from_slice(&[9; 32]);
    grant.extend_from_slice(&1_u64.to_be_bytes());
    crate::grant_node::append_node_for_tests(&mut grant, 1);
    let mut payload = vec![0x01];
    let entries: [(u8, &[u8]); 4] = [
        (0x01, &text_body),
        (0x0C, &grant),
        (0x0E, &[number; 16]),
        (0x10, &crate::test_network::SENT_MS.to_be_bytes()),
    ];
    for (kind, body) in entries {
        payload.push(kind);
        payload.extend_from_slice(&u32::try_from(body.len()).unwrap().to_be_bytes());
        payload.extend_from_slice(body);
    }
    payload
}

/// `from` seals `payload` as it is on `session`: in the frame of a first message until the other
/// side answered.
fn seal(from: &Peer, session: &mut Session, payload: &[u8]) -> Vec<u8> {
    let keys = from.account.keys().unwrap();
    let records = from
        .profile
        .published_records_crypto(&from.id())
        .unwrap()
        .unwrap();
    let starting = match session.session_binding(
        from.profile.device_key_for_test(),
        records.device_list_crypto(),
    ) {
        Ok(pending) => {
            let (doc, list) = (&from.identity_doc, &from.device_list);
            let frame = frame::encode(pending.binding(), doc, list, payload).unwrap();
            Some(
                pending
                    .seal(&padding::pad_session_start(&frame).unwrap())
                    .unwrap(),
            )
        }
        Err(BindingError::NotSessionStarting) => None,
        Err(refused) => panic!("{refused:?}"),
    };
    let ciphertext = starting.unwrap_or_else(|| {
        session
            .encrypt(&padding::pad_ratchet(payload).unwrap())
            .unwrap()
    });
    Envelope {
        sender_identity: *keys.identity_public_key(),
        sender_claim: ClaimedPqKeyHash::from_bytes(*keys.pq_key_hash().as_bytes()),
        sender_device: from.account.device_id(),
        ciphertext,
    }
    .encode()
}

/// Bob opens `blob` with his real inbox, which refuses it for the length of its text and leaves
/// every row as it was; then his receiver reads it from `source` and confirms it, so the node
/// deletes it.
async fn is_refused_whole(scene: &Scene, blob: &[u8], source: BlobSource) {
    let reader = &scene.bob;
    let before = reader.profile.rows_for_a_test();

    let mut opens = ProfileOpens::new(reader.profile.inbox(clock()));
    let refused = opens.open(&reader.account, blob, source);

    assert!(
        matches!(
            refused,
            Err(ReceiveError::Core(CoreCause(CoreError::PayloadEnvelope(
                PayloadEnvelopeError::BodyTooLarge
            ))))
        ),
        "{refused:?}"
    );
    assert!(reader.profile.rows_for_a_test() == before, "a row changed");
    let node = Node::default();
    node.put(source, blob.to_vec());
    let acks = CountedAcks::default();
    let mut receiver = bobs_receiver(&reader.profile, &scene.sent, &node, Box::new(acks));
    assert!(receiver.poll().await.unwrap().is_none());
    let confirms = node.confirms();
    assert_eq!(confirms.len(), 1);
    assert_eq!(confirms[0].digests, [digest_of(blob)]);
    assert!(node.held(source).is_empty(), "the node deleted the blob");
}

/// What Bob's receiver hands out for `blob`, the one blob in `source`.
async fn read(scene: &Scene, blob: Vec<u8>, source: BlobSource) -> InboxOutcome {
    let node = Node::default();
    node.put(source, blob);
    let acks = CountedAcks::default();
    let mut receiver = bobs_receiver(&scene.bob.profile, &scene.sent, &node, Box::new(acks));
    receiver.poll().await.unwrap().expect("the blob opens")
}

fn too_long() -> Vec<u8> {
    vec![b'x'; MAX_TEXT_BYTES + 1]
}

#[tokio::test]
async fn a_longer_text_from_the_wire_is_refused_whole() {
    let mut scene = Scene::new().await;
    let mut session = session_with(&scene.alice, &mut scene.bob).await;
    let first = seal(&scene.alice, &mut session, &payload_of(b"hello", 1));
    read(&scene, first, BlobSource::Mailbox).await;
    let to_alice = (scene.alice.id(), scene.alice.account.device_id());
    let reply = alice_seals(&scene.bob, &mut scene.alice.served, to_alice, b"reply").await;
    let reply = Envelope::decode(&reply).unwrap().ciphertext;
    session.decrypt(&reply).unwrap();
    let blob = seal(&scene.alice, &mut session, &payload_of(&too_long(), 2));
    assert!(!Inbox::starts_session(&blob).unwrap(), "a later message");
    let (alice, owed) = (
        scene.alice.remote(),
        scene.bob.profile.owed_acks(None).len(),
    );
    let row = scene.bob.row_for(&alice).expect("a session row");

    is_refused_whole(&scene, &blob, BlobSource::Mailbox).await;

    assert_eq!(scene.bob.row_for(&alice), Some(row));
    assert_eq!(scene.bob.profile.owed_acks(None).len(), owed);
    let next = seal(&scene.alice, &mut session, &payload_of(b"next", 3));
    let read = read(&scene, next, BlobSource::Mailbox).await;
    let (InboxOutcome::Message(text, _) | InboxOutcome::UnconfirmedMessage(text)) = read else {
        panic!("the next message opens");
    };
    assert_eq!(text.as_slice(), b"next");
}

#[tokio::test]
async fn a_first_message_with_a_longer_text_leaves_no_contact_no_request_and_no_session() {
    let mut scene = Scene::new().await;
    let carol = peer("carol", 1).await;
    let mut session = session_with(&carol, &mut scene.bob).await;
    let blob = seal(&carol, &mut session, &payload_of(&too_long(), 1));
    assert!(Inbox::starts_session(&blob).unwrap());

    is_refused_whole(&scene, &blob, BlobSource::IntroQueue).await;

    let digits = lowercase_hex(carol.id().as_bytes());
    let named = scene.bob.profile.row_names_holding_for_a_test(&digits);
    assert_eq!(named, Vec::<String>::new());
    assert_eq!(scene.bob.row_for(&carol.remote()), None);
    let next = seal(&carol, &mut session, &payload_of(b"may I?", 2));
    let read = read(&scene, next, BlobSource::IntroQueue).await;
    assert!(
        matches!(read, InboxOutcome::MessageRequest { .. }),
        "the next message makes the request"
    );
}
