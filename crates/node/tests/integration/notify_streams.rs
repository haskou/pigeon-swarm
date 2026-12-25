// SPDX-License-Identifier: AGPL-3.0-only
//! The notify streams of `/pigeon/mailbox-notify/1` and `/pigeon/intro-notify/1`
//! (ADR 0036) behind a real node over libp2p: the node is wired by the
//! production function, keys and proofs are real, and a stream is read one byte
//! at a time by `common::notify_client`.
//!
//! The rules of one piece (the hub, the classes, the check of a subscribe, the
//! closing registry) are unit tests under `src/notify/tests/`; here they meet the
//! network: the status bytes, the caps, the refusal rules of a stream, what a
//! landing or a change of the registration does to a stream, and one stream per
//! test, so a test names the rule it pins. Heartbeat, dead streams and the
//! connection a held stream keeps open are `notify_timing.rs`.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::common;

use std::time::Duration;

use common::{
    WAIT,
    intro_node::{ServedIntro, denied, put_request, reserve_request},
    mailbox_owner::{Owner, register_request},
    notify_client::{
        Read, Subscription, accepted_mailbox_stream, blob, connected, intro_stream, mailbox_stream,
        now_ms, put, registered, serve_notify,
    },
    records::{Account, Device},
};
use pigeon_proto::{
    directory::{DirectoryRequest, DirectoryResponse, RecordKind},
    mailbox_v1::{
        Request, Response,
        notify::{IntroNotifySubscribe, NodeFrame, NotifyKind, NotifySubscribe, SubscribeStatus},
    },
};

/// How long a test waits for something that must not happen.
const QUIET: Duration = Duration::from_millis(700);

/// How long a test waits for an end it expects soon.
const SOON: Duration = Duration::from_secs(5);

async fn notice(stream: &mut Subscription, client: &mut common::TestClient) {
    assert_eq!(
        stream.frame(client, WAIT).await,
        Ok(Some(NodeFrame::Notice))
    );
    assert!(stream.answer(client).await);
}

// ---- status bytes ---------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn a_registered_mailbox_with_a_good_proof_is_accepted_and_hears_nothing_until_a_landing() {
    let served = serve_notify(&[]).await;
    let (mut holder, node) = connected(&served).await;
    let owner = registered(&mut holder, node).await;
    let mut stream = accepted_mailbox_stream(&mut holder, node, &owner).await;
    assert_eq!(stream.frame(&mut holder, QUIET).await, Ok(None));
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unknown_mailbox_and_a_wrong_proof_are_answered_with_status_01_and_the_stream_ends() {
    let served = serve_notify(&[]).await;
    let (mut client, node) = connected(&served).await;
    let registered_owner = registered(&mut client, node).await;
    let stranger = Owner::new();
    let mut unknown = mailbox_stream(&mut client, node, &stranger).await;
    assert_eq!(
        unknown.status(&mut client).await,
        Some(SubscribeStatus::Denied)
    );
    assert!(unknown.ended_within(&mut client, SOON).await);

    // The proof of another key under a registered id.
    let (mut other, node) = connected(&served).await;
    let mut wrong = other
        .subscribe(node, NotifyKind::Mailbox, |peer, nonce| {
            let mut bytes = stranger.notify_subscribe(peer, nonce);
            bytes[..32].copy_from_slice(registered_owner.id().as_bytes());
            bytes
        })
        .await;
    assert_eq!(
        wrong.status(&mut other).await,
        Some(SubscribeStatus::Denied)
    );
    assert!(wrong.ended_within(&mut other, SOON).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_subscribe_signed_on_another_stream_is_denied() {
    let served = serve_notify(&[]).await;
    let (mut first, node) = connected(&served).await;
    let owner = registered(&mut first, node).await;
    let mut seen = Vec::new();
    let mut original = first
        .subscribe(node, NotifyKind::Mailbox, |peer, nonce| {
            seen = owner.notify_subscribe(peer, nonce);
            seen.clone()
        })
        .await;
    assert_eq!(
        original.status(&mut first).await,
        Some(SubscribeStatus::Accepted)
    );

    // The same bytes on a stream with another nonce do not verify.
    let (mut replayer, node) = connected(&served).await;
    let mut replay = replayer
        .subscribe(node, NotifyKind::Mailbox, |_, _| seen)
        .await;
    assert_eq!(
        replay.status(&mut replayer).await,
        Some(SubscribeStatus::Denied)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_node_that_is_full_answers_02_and_keeps_the_stream_it_has() {
    let served = serve_notify(&["--max-notify-streams", "1"]).await;
    let (mut first, node) = connected(&served).await;
    let (mut second, _) = connected(&served).await;
    let (mut writer, _) = connected(&served).await;
    let (old, new) = (
        registered(&mut first, node).await,
        registered(&mut second, node).await,
    );
    let mut kept = accepted_mailbox_stream(&mut first, node, &old).await;

    let mut refused = mailbox_stream(&mut second, node, &new).await;
    assert_eq!(
        refused.status(&mut second).await,
        Some(SubscribeStatus::NoCapacity)
    );
    assert!(refused.ended_within(&mut second, SOON).await);

    // The old stream still hears its mailbox.
    put(&served, &mut writer, node, &old, &blob(1)).await;
    notice(&mut kept, &mut first).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_source_prefix_holds_half_of_its_connection_share_and_the_next_stream_gets_02() {
    // A share of 4 connections gives 2 streams to a prefix (ADR 0036 rule 5).
    let served = serve_notify(&[
        "--max-incoming-per-prefix",
        "4",
        "--max-pending-per-prefix",
        "2",
        "--peer-reserved-slots",
        "0",
    ])
    .await;
    let mut held = Vec::new();
    for _ in 0..2 {
        let (mut client, node) = connected(&served).await;
        let owner = registered(&mut client, node).await;
        let stream = accepted_mailbox_stream(&mut client, node, &owner).await;
        held.push((client, stream));
    }
    let (mut third, node) = connected(&served).await;
    let owner = registered(&mut third, node).await;
    let mut refused = mailbox_stream(&mut third, node, &owner).await;
    assert_eq!(
        refused.status(&mut third).await,
        Some(SubscribeStatus::NoCapacity)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_second_stream_of_a_mailbox_replaces_the_first_even_when_the_node_is_full() {
    let served = serve_notify(&["--max-notify-streams", "1"]).await;
    let (mut first, node) = connected(&served).await;
    let (mut second, _) = connected(&served).await;
    let (mut writer, _) = connected(&served).await;
    let owner = registered(&mut first, node).await;
    let mut old = accepted_mailbox_stream(&mut first, node, &owner).await;
    let mut new = accepted_mailbox_stream(&mut second, node, &owner).await;
    assert!(old.ended_within(&mut first, SOON).await);

    put(&served, &mut writer, node, &owner, &blob(2)).await;
    notice(&mut new, &mut second).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_subscribe_with_a_bad_proof_for_a_held_mailbox_is_denied_and_the_held_stream_stays() {
    let served = serve_notify(&[]).await;
    let (mut first, node) = connected(&served).await;
    let (mut attacker, _) = connected(&served).await;
    let (mut writer, _) = connected(&served).await;
    let owner = registered(&mut first, node).await;
    let mut held = accepted_mailbox_stream(&mut first, node, &owner).await;

    // The id of the held mailbox under the proof of another key: verified before it is admitted,
    // so it replaces nothing.
    let stranger = Owner::new();
    let mut forged = attacker
        .subscribe(node, NotifyKind::Mailbox, |peer, nonce| {
            let mut bytes = stranger.notify_subscribe(peer, nonce);
            bytes[..32].copy_from_slice(owner.id().as_bytes());
            bytes
        })
        .await;
    assert_eq!(
        forged.status(&mut attacker).await,
        Some(SubscribeStatus::Denied)
    );

    put(&served, &mut writer, node, &owner, &blob(3)).await;
    notice(&mut held, &mut first).await;
}

// ---- rules of a stream ----------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn a_stream_that_sends_no_subscribe_is_dropped_when_the_wait_is_over() {
    let served = serve_notify(&["--challenge-ttl-secs", "1"]).await;
    let (mut client, node) = connected(&served).await;
    let mut silent = client.open_unsubscribed(node, NotifyKind::Mailbox).await;
    let _nonce = silent.nonce(&mut client).await;
    // The wait is the challenge validity: no byte, then the end, never a status.
    assert_eq!(silent.read(&mut client, SOON).await, Read::End);

    // A subscribe that stops half way is the same.
    let (mut other, node) = connected(&served).await;
    let mut partial = other.open_unsubscribed(node, NotifyKind::Mailbox).await;
    let _nonce = partial.nonce(&mut other).await;
    assert!(partial.send(&mut other, &[7; 40]).await);
    assert_eq!(partial.read(&mut other, SOON).await, Read::End);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_subscribe_that_comes_after_the_wait_is_dropped_with_no_status() {
    let served = serve_notify(&["--challenge-ttl-secs", "1"]).await;
    let (mut client, node) = connected(&served).await;
    let owner = registered(&mut client, node).await;
    let mut late = client.open_unsubscribed(node, NotifyKind::Mailbox).await;
    let nonce = late.nonce(&mut client).await;
    client
        .drive(tokio::time::sleep(Duration::from_secs(2)))
        .await;
    // The node gave up at the end of the wait; the proof is good and too late.
    let _ = late
        .send(&mut client, &owner.notify_subscribe(&node, &nonce))
        .await;
    assert_eq!(late.read(&mut client, SOON).await, Read::End);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_byte_sent_before_the_status_ends_the_stream_with_no_status() {
    let served = serve_notify(&[]).await;
    let (mut client, node) = connected(&served).await;
    let owner = registered(&mut client, node).await;
    let mut eager = client
        .subscribe(node, NotifyKind::Mailbox, |peer, nonce| {
            // The subscribe and a byte that answers nothing, in one write.
            let mut bytes = owner.notify_subscribe(peer, nonce);
            bytes.push(0x00);
            bytes
        })
        .await;
    assert_eq!(eager.read(&mut client, SOON).await, Read::End);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_byte_that_answers_no_frame_ends_an_accepted_stream() {
    let served = serve_notify(&[]).await;
    let (mut client, node) = connected(&served).await;
    let owner = registered(&mut client, node).await;
    let mut stream = accepted_mailbox_stream(&mut client, node, &owner).await;
    assert!(stream.send(&mut client, &[0x00]).await);
    assert!(stream.ended_within(&mut client, SOON).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refused_stream_is_closed_by_the_node_after_its_status() {
    let served = serve_notify(&[]).await;
    let (mut client, node) = connected(&served).await;
    let mut refused = mailbox_stream(&mut client, node, &Owner::new()).await;
    assert_eq!(refused.read(&mut client, WAIT).await, Read::Byte(0x01));
    assert_eq!(refused.read(&mut client, SOON).await, Read::End);
}

/// A node whose connections get one request token and one more a second, and
/// that gives up on a request it holds after two seconds.
async fn node_with_one_token() -> ServedIntro {
    serve_notify(&[
        "--requests-per-second",
        "1",
        "--request-burst",
        "1",
        "--request-timeout-secs",
        "2",
    ])
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_notify_stream_spends_a_request_token_before_the_node_writes_its_nonce() {
    let served = node_with_one_token().await;
    let (mut client, node) = connected(&served).await;
    // The first stream takes the one token and gets its nonce.
    let mut first = client.open_unsubscribed(node, NotifyKind::Mailbox).await;
    let _nonce = first.nonce(&mut client).await;
    drop(first);
    // The node reads the end of the first stream and frees the place of the
    // connection; the second stream then meets an empty bucket, not the cap of
    // one stream per connection.
    client
        .drive(tokio::time::sleep(Duration::from_millis(300)))
        .await;
    let mut second = client.open_unsubscribed(node, NotifyKind::Mailbox).await;
    assert_eq!(second.read(&mut client, SOON).await, Read::End);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_request_after_a_notify_stream_meets_the_empty_bucket_and_is_dropped() {
    let served = node_with_one_token().await;
    let (mut client, node) = connected(&served).await;
    let mut first = client.open_unsubscribed(node, NotifyKind::Mailbox).await;
    let _nonce = first.nonce(&mut client).await;
    drop(first);
    let request = register_request(&Owner::new().record(1));
    assert!(client.request_v1(node, request).await.is_err());
}

// ---- connection classes ---------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn a_mailbox_stream_is_refused_on_a_connection_that_carried_a_named_request() {
    let served = serve_notify(&[]).await;
    let (mut client, node) = connected(&served).await;
    let account = Account::alice();
    // Class N: a reservation names an account.
    assert_eq!(
        client
            .request_v1(node, reserve_request(&account, 1))
            .await
            .unwrap(),
        denied()
    );
    let mut stream = client.open_unsubscribed(node, NotifyKind::Mailbox).await;
    assert_eq!(stream.read(&mut client, SOON).await, Read::End);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_mailbox_stream_is_refused_on_a_connection_that_asked_the_directory() {
    let served = serve_notify(&[]).await;
    let (mut client, node) = connected(&served).await;
    // Class N: every directory request but `OpenNetwork` is about an account.
    let fetch = DirectoryRequest::FetchRecord {
        kind: RecordKind::Profile,
        account_id: [1; 32],
    };
    client.directory_request(node, fetch).await.unwrap();
    let mut stream = client.open_unsubscribed(node, NotifyKind::Mailbox).await;
    assert_eq!(stream.read(&mut client, SOON).await, Read::End);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_intro_stream_is_refused_on_a_connection_that_carried_an_own_request() {
    let served = serve_notify(&[]).await;
    let (mut client, node) = connected(&served).await;
    // Class U: a registration proves a key and names no account.
    registered(&mut client, node).await;
    let mut stream = client.open_unsubscribed(node, NotifyKind::Intro).await;
    assert_eq!(stream.read(&mut client, SOON).await, Read::End);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_connection_that_carried_both_classes_holds_no_stream() {
    let served = serve_notify(&[]).await;
    let (mut client, node) = connected(&served).await;
    registered(&mut client, node).await;
    let _ = client
        .request_v1(node, reserve_request(&Account::alice(), 1))
        .await
        .unwrap();
    for kind in NotifyKind::ALL {
        let mut stream = client.open_unsubscribed(node, kind).await;
        assert_eq!(stream.read(&mut client, SOON).await, Read::End, "{kind:?}");
    }
}

// ---- landings -------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn a_stored_put_gives_the_stream_of_its_mailbox_one_notice_and_no_other_stream_any() {
    let served = serve_notify(&[]).await;
    let (mut holder, node) = connected(&served).await;
    let (mut other_holder, _) = connected(&served).await;
    let (mut writer, _) = connected(&served).await;
    let (target, bystander) = (
        registered(&mut holder, node).await,
        registered(&mut other_holder, node).await,
    );
    let mut watching = accepted_mailbox_stream(&mut holder, node, &target).await;
    let mut elsewhere = accepted_mailbox_stream(&mut other_holder, node, &bystander).await;

    put(&served, &mut writer, node, &target, &blob(3)).await;
    notice(&mut watching, &mut holder).await;
    assert_eq!(elsewhere.frame(&mut other_holder, QUIET).await, Ok(None));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_put_that_is_stored_already_and_a_refused_put_give_no_notice() {
    let served = serve_notify(&[]).await;
    let (mut holder, node) = connected(&served).await;
    let (mut writer, _) = connected(&served).await;
    let owner = registered(&mut holder, node).await;
    let mut stream = accepted_mailbox_stream(&mut holder, node, &owner).await;

    put(&served, &mut writer, node, &owner, &blob(4)).await;
    notice(&mut stream, &mut holder).await;
    // The same blob again is stored once: nothing new landed.
    put(&served, &mut writer, node, &owner, &blob(4)).await;
    // A write that does not verify stores nothing.
    let mut forged = owner.put(&blob(5), now_ms(&served));
    forged.proof.signature = [9; 64];
    assert_ne!(
        writer.request_v1(node, Request::Put(forged)).await.unwrap(),
        Response::Put
    );
    assert_eq!(stream.frame(&mut holder, QUIET).await, Ok(None));
}

#[tokio::test(flavor = "multi_thread")]
async fn landings_while_a_frame_is_unanswered_give_one_more_notice_after_the_answer() {
    let served = serve_notify(&[]).await;
    let (mut holder, node) = connected(&served).await;
    let (mut writer, _) = connected(&served).await;
    let owner = registered(&mut holder, node).await;
    let mut stream = accepted_mailbox_stream(&mut holder, node, &owner).await;

    put(&served, &mut writer, node, &owner, &blob(6)).await;
    assert_eq!(
        stream.frame(&mut holder, WAIT).await,
        Ok(Some(NodeFrame::Notice))
    );
    // Three more landings while the first frame is unanswered: no frame comes.
    for n in 7..10 {
        put(&served, &mut writer, node, &owner, &blob(n)).await;
    }
    assert_eq!(stream.frame(&mut holder, QUIET).await, Ok(None));
    // The answer frees the stream: one notice for the three, then quiet.
    assert!(stream.answer(&mut holder).await);
    notice(&mut stream, &mut holder).await;
    assert_eq!(stream.frame(&mut holder, QUIET).await, Ok(None));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_put_intro_gives_the_intro_stream_of_its_device_a_notice() {
    let (account, device) = (Account::alice(), Device::new(1));
    let node = common::intro_node::IntroNode::new(&[]);
    node.make_custodian(&account, &device);
    let served = node.serve().await;
    let (mut holder, node_peer) = connected(&served).await;
    let (mut stranger, _) = connected(&served).await;
    let mut stream = intro_stream(&mut holder, node_peer, &account, &device, 1).await;
    assert_eq!(
        stream.status(&mut holder).await,
        Some(SubscribeStatus::Accepted)
    );
    assert!(stream.answer(&mut holder).await);

    let Response::ReserveIntro { ticket } = stranger
        .request_v1(node_peer, reserve_request(&account, 1))
        .await
        .unwrap()
    else {
        panic!("no ticket");
    };
    assert_eq!(
        stranger
            .request_v1(node_peer, put_request(&account, 1, ticket, 0x77))
            .await
            .unwrap(),
        Response::PutIntro
    );
    notice(&mut stream, &mut holder).await;
}

// ---- intro subscribe ------------------------------------------------------

fn intro_subscribe_bytes(account: &Account, device_id: u8) -> Vec<u8> {
    NotifySubscribe::Intro(IntroNotifySubscribe {
        account_id: account.account_id_bytes(),
        device_id,
        auth_proof: [0x5a; 64],
    })
    .encode()
}

#[tokio::test(flavor = "multi_thread")]
async fn an_intro_subscribe_of_device_0_or_above_127_is_answered_with_status_01() {
    let (account, device) = (Account::alice(), Device::new(1));
    let node = common::intro_node::IntroNode::new(&[]);
    node.make_custodian(&account, &device);
    let served = node.serve().await;
    for device_id in [0, 128, 255] {
        let (mut client, node_peer) = connected(&served).await;
        let bytes = intro_subscribe_bytes(&account, device_id);
        assert_eq!(bytes.len(), 97);
        let mut stream = client
            .subscribe(node_peer, NotifyKind::Intro, |_, _| bytes)
            .await;
        assert_eq!(
            stream.status(&mut client).await,
            Some(SubscribeStatus::Denied),
            "device {device_id}"
        );
        assert!(stream.ended_within(&mut client, SOON).await);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_intro_subscribe_for_an_account_the_node_does_not_know_is_status_01() {
    let served = serve_notify(&[]).await;
    let (mut client, node) = connected(&served).await;
    let (account, device) = (Account::bob(), Device::new(1));
    let mut stream = intro_stream(&mut client, node, &account, &device, 1).await;
    assert_eq!(
        stream.status(&mut client).await,
        Some(SubscribeStatus::Denied)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_intro_subscribe_signed_by_another_key_of_the_account_is_status_01() {
    let (account, device) = (Account::alice(), Device::new(1));
    let node = common::intro_node::IntroNode::new(&[]);
    node.make_custodian(&account, &device);
    let served = node.serve().await;
    let (mut client, node_peer) = connected(&served).await;
    let mut stream = intro_stream(&mut client, node_peer, &account, &Device::new(1), 1).await;
    assert_eq!(
        stream.status(&mut client).await,
        Some(SubscribeStatus::Denied)
    );
}

// ---- closes ---------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn a_rotation_of_the_registration_closes_the_stream_of_the_mailbox() {
    let served = serve_notify(&[]).await;
    let (mut holder, node) = connected(&served).await;
    let (mut other, _) = connected(&served).await;
    let (owner, bystander) = (
        registered(&mut holder, node).await,
        registered(&mut other, node).await,
    );
    let mut stream = accepted_mailbox_stream(&mut holder, node, &owner).await;
    let mut untouched = accepted_mailbox_stream(&mut other, node, &bystander).await;

    assert_eq!(
        holder
            .request_v1(node, register_request(&owner.record(2)))
            .await
            .unwrap(),
        Response::Register
    );
    assert!(stream.ended_within(&mut holder, SOON).await);
    assert_eq!(untouched.frame(&mut other, QUIET).await, Ok(None));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_revoked_device_loses_its_intro_stream() {
    let (account, first, second) = (Account::alice(), Device::new(1), Device::new(1));
    let node = common::intro_node::IntroNode::new(&[]);
    node.make_custodian(&account, &first);
    let served = node.serve().await;
    let (mut holder, node_peer) = connected(&served).await;
    let mut stream = intro_stream(&mut holder, node_peer, &account, &first, 1).await;
    assert_eq!(
        stream.status(&mut holder).await,
        Some(SubscribeStatus::Accepted)
    );
    assert!(stream.answer(&mut holder).await);

    let answer = served
        .node
        .directory_request(DirectoryRequest::PublishRecord {
            kind: RecordKind::DeviceList,
            record: account.list_revoking(2, &[&second], &[&first]),
        });
    assert!(
        matches!(answer, DirectoryResponse::PublishRecord { version: 2 }),
        "{answer:?}"
    );
    assert!(stream.ended_within(&mut holder, SOON).await);
}
