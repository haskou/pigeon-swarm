// SPDX-License-Identifier: AGPL-3.0-only
//! A text of exactly `MAX_TEXT_BYTES` bytes through every kind of send, each with the write grant
//! that may go beside it: a text that the app takes is one that a send can carry and the other side
//! can keep (ADR 0021 section 2.5.3, "Text body").

use std::time::Duration;

use pigeon_core::payload::BlobSource;
use pigeon_crypto::{
    mailbox_write_key::MailboxWriteKey,
    write_grant::{GrantNode, MAX_WRITE_GRANT_LEN},
};
use pigeon_proto::{mailbox_id::MailboxId, payload_envelope::MAX_TEXT_BYTES};
use pigeon_store::error::{MessageRequestError, StoreError};

use super::{
    super::{
        pending_scene::{Kept, parties, start},
        seen_messages::{bob_wrote_first, established, id, request_texts, send_id, texts},
    },
    *,
};
use crate::{
    error::{SdkError, StoreCause},
    peer::fetch_verified_bundle,
    profile::devices::grants::gate::delete_session_row,
};

/// The wait before a copy that nothing acknowledged is sealed again.
const RESEAL_WAIT: Duration = Duration::from_hours(72);

/// A text of the limit in which a lost or moved byte shows.
fn longest_text() -> Vec<u8> {
    (b'a'..=b'z').cycle().take(MAX_TEXT_BYTES).collect()
}

/// A write grant of the most bytes: the longest network id and the longest node.
fn largest_grant() -> WriteGrant {
    let grant = WriteGrant::new(
        network(&[b'n'; 255]),
        MailboxId::new([7; 32]),
        &MailboxWriteKey::generate_for_tests().unwrap(),
        1,
        GrantNode::new(&[b'a'; 255]).unwrap(),
    );
    assert_eq!(grant.encoded_len(), MAX_WRITE_GRANT_LEN);
    grant
}

/// A conversation of `from` that starts a session with the device of `to`.
async fn fresh_conversation(from: &Party, to: &mut Party) -> OutboundConversation {
    let (peer, device) = (to.account_id(), to.remote());
    let keys = to.account.keys().unwrap();
    let fetched = fetch_verified_bundle(&mut to.served, &peer, keys, &device)
        .await
        .unwrap();
    OutboundConversation::start_to_device(
        &from.account,
        &device,
        &fetched.bundle,
        fetched.one_time_prekey.as_ref(),
        clock(),
    )
    .unwrap()
}

/// Alice seals `text` with the largest grant for Bob, who accepted her, and Bob opens it from
/// `source`: the text of the newest row of his chat.
fn read_beside_the_largest_grant(
    alice: &Party,
    bob: &Party,
    conversation: &mut OutboundConversation,
    text: &[u8],
    source: BlobSource,
) -> Vec<u8> {
    bob.profile.accept_request_for_a_test(&alice.account_id());
    let class = match source {
        BlobSource::Mailbox => SizeClass::MailboxPut,
        BlobSource::IntroQueue => SizeClass::IntroQueue,
    };
    let records = alice
        .profile
        .published_records_crypto(&alice.account_id())
        .unwrap()
        .unwrap();
    let (identity_doc, device_list) = records.records_to_hand_out().unwrap();
    let sending = SendingDevice::new(
        alice.profile.device_key_for_test(),
        records.device_list_crypto(),
        identity_doc,
        device_list,
    )
    .unwrap();
    let sealed = conversation
        .seal_from_device(
            &OutgoingPayload::text(text, &id(9), crate::test_network::SENT_MS)
                .with_grant(&largest_grant()),
            class,
            &sending,
        )
        .unwrap();
    let mut inbox = bob.profile.inbox(clock());
    inbox.read_handing(&bob.account, &sealed, source).unwrap();
    texts(bob, alice).remove(0)
}

async fn in_a_later_message(text: &[u8], source: BlobSource) -> Vec<u8> {
    let (alice, bob) = established().await;
    let mut conversation = conversation_with(&alice, &bob);
    read_beside_the_largest_grant(&alice, &bob, &mut conversation, text, source)
}

async fn in_a_first_message(text: &[u8]) -> Vec<u8> {
    let (alice, mut bob) = bob_wrote_first().await;
    let mut conversation = fresh_conversation(&alice, &mut bob).await;
    read_beside_the_largest_grant(
        &alice,
        &bob,
        &mut conversation,
        text,
        BlobSource::IntroQueue,
    )
}

/// Bob writes to Alice, who has never heard of him: the text waits with his request and is in the
/// chat once she accepts him.
async fn to_a_person_who_does_not_know_the_sender(text: &[u8]) -> Vec<u8> {
    let clock = start();
    let (mut alice, bob, node) = parties(&clock).await;
    let sealed = send_id(&bob, &mut alice, text, id(1)).await;
    open(&alice, &sealed).unwrap();
    assert!(
        request_texts(&alice, &bob) == [text],
        "it is kept with the request"
    );
    let mut run = Kept::looked_up(&alice, &bob, node, clock).await;

    run.messenger
        .accept(&mut run.inbox, &run.card, &run.network)
        .await
        .unwrap();

    let account = crate::identifiers::AccountId::from_crypto(bob.account_id());
    assert!(
        matches!(
            alice.profile.message_request_texts(&account),
            Err(SdkError::Store(StoreCause(StoreError::MessageRequest(
                MessageRequestError::NotARequest
            ))))
        ),
        "the request is over"
    );
    texts(&alice, &bob).remove(0)
}

/// The text that Bob reads in the newest blob that the node took from Alice.
fn read_by_bob(bob: &Party, run: &Kept<'_>) -> Vec<u8> {
    let newest = run.mesh.stored_intros().pop().expect("a node took it");
    open(bob, &newest.blob).unwrap().as_slice().to_vec()
}

async fn kept_while_no_node_answered(text: &[u8]) -> Vec<u8> {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Kept::stored(&alice, &bob, node, clock).await;
    run.down();
    run.send(text).await.unwrap();
    assert_eq!(run.pending_names().len(), 1, "kept and not sealed");
    assert_eq!(run.mesh.stored_intros().len(), 0);
    run.up();

    run.resend().await.unwrap();

    read_by_bob(&bob, &run)
}

/// The new seal of a copy that nothing acknowledged, on a new state beside the one of the first
/// seal or, when Alice lost her session, on a new session. The first seal is lost.
async fn sealed_again(text: &[u8], session_lost: bool) -> Vec<u8> {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Kept::stored(&alice, &bob, node, clock).await;
    run.send(text).await.unwrap();
    if session_lost {
        assert!(delete_session_row(&alice.profile, &bob.remote()));
    }
    run.pass(RESEAL_WAIT);

    run.resend().await.unwrap();

    assert_eq!(run.mesh.stored_intros().len(), 2);
    let started = run
        .directory
        .lock()
        .unwrap()
        .requests
        .iter()
        .filter(|request| matches!(request, DirectoryRequest::FetchBundle { .. }))
        .count();
    assert_eq!(started, 2, "one state for each seal");
    read_by_bob(&bob, &run)
}

#[tokio::test]
async fn a_text_of_the_limit_goes_through_every_kind_of_send() {
    let text = longest_text();
    let read = [
        (
            "a later message",
            in_a_later_message(&text, BlobSource::Mailbox).await,
        ),
        (
            "a later message in the intro queue",
            in_a_later_message(&text, BlobSource::IntroQueue).await,
        ),
        ("a first message", in_a_first_message(&text).await),
        (
            "a first message to a person who does not know the sender",
            to_a_person_who_does_not_know_the_sender(&text).await,
        ),
        (
            "a text kept while no node answered",
            kept_while_no_node_answered(&text).await,
        ),
        (
            "a new seal on a new state",
            sealed_again(&text, false).await,
        ),
        (
            "a new seal after the session was lost",
            sealed_again(&text, true).await,
        ),
    ];

    for (kind, read) in read {
        assert!(read == text, "{kind}: {} bytes came back", read.len());
    }
}
