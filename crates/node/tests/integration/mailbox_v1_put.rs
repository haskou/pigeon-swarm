// SPDX-License-Identifier: AGPL-3.0-only
//! `Put` on `/pigeon/mailbox/1` behind a real in-process node, over libp2p, with
//! real mailbox keys, real write keys, real `XEdDSA` write proofs, a real
//! `SQLite` file and a clock the test moves by hand (ADR 0021 section 2.5).
//!
//! The rules and their order are unit tests in `mailbox_v1/tests/write.rs`;
//! here they meet the network: the authenticated peer id that decides replica
//! treatment, the node time in a timestamp refusal, the `INVALID` answer to
//! every request the protocol refuses before a service sees it, and a blob
//! written over one connection and read with a signed `Get` over another.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::common;

use std::{sync::Arc, time::Duration};

use common::{
    TestClient,
    mailbox_owner::{Owner, fresh_write_key, register_request},
    raw_v1::RawClient,
    served::{OPEN, Served, serve_v1, serve_v1_with},
};
use libp2p::PeerId;
use pigeon_crypto::{clock::Clock as _, mailbox_write_proof::BlobDigest};
use pigeon_node::identity::NodeKeypair;
use pigeon_node::{mailbox_v1::replay::MemoryConfirmState, store::MailboxStore as _};
use pigeon_proto::mailbox_v1::{
    ChallengeRequest, ErrorCode, Put, Request, Response, limits::MAX_REQUEST_BYTES,
};

const BLOB: &[u8] = b"an encrypted blob, as the node sees it";
const WINDOW_MS: u64 = 300_000;

fn denied() -> Response {
    Response::Error(ErrorCode::Denied)
}

fn invalid() -> Response {
    Response::Error(ErrorCode::Invalid)
}

fn blobs(blobs: &[&[u8]]) -> Response {
    Response::Get {
        blobs: blobs.iter().map(|blob| blob.to_vec()).collect(),
    }
}

/// The node's time in milliseconds.
fn now_ms(node: &Served) -> u64 {
    u64::try_from(
        node.clock
            .now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap()
}

/// Registers a new mailbox at `node` over `client`.
async fn registered(client: &mut TestClient, peer: PeerId) -> Owner {
    let owner = Owner::new();
    assert_eq!(
        client
            .request_v1(peer, register_request(&owner.record(1)))
            .await
            .unwrap(),
        Response::Register
    );
    owner
}

fn replica(put: &Put) -> Request {
    Request::Put(Put {
        replica: true,
        ..put.clone()
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn a_signed_put_over_one_connection_is_read_with_a_signed_get_over_another() {
    let node = serve_v1(OPEN).await;
    let mut writer = TestClient::new();
    let to_node = writer.connect(&node.addr).await;
    let owner = registered(&mut writer, to_node).await;
    let put = owner.put(BLOB, now_ms(&node));
    assert_eq!(
        writer
            .request_v1(to_node, Request::Put(put.clone()))
            .await
            .unwrap(),
        Response::Put
    );
    // A retry of the same blob is answered as applied and stored once.
    assert_eq!(
        writer.request_v1(to_node, Request::Put(put)).await.unwrap(),
        Response::Put
    );
    let mut reader = TestClient::new();
    let to_node = reader.connect(&node.addr).await;
    assert_eq!(reader.read_v1(to_node, &owner).await, blobs(&[BLOB]));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_client_with_the_replica_flag_is_refused_invalid_and_stores_nothing() {
    let node = serve_v1(OPEN).await;
    let mut client = TestClient::new();
    let peer = client.connect(&node.addr).await;
    let owner = registered(&mut client, peer).await;
    let now = now_ms(&node);
    // A valid proof, an old one and one for a mailbox nobody registered: the
    // flag is looked at first, so all three get the one answer.
    let stranger = Owner::new();
    for put in [
        owner.put(BLOB, now),
        owner.put(BLOB, now - 10 * WINDOW_MS),
        stranger.put(BLOB, now),
    ] {
        assert_eq!(
            client.request_v1(peer, replica(&put)).await.unwrap(),
            invalid()
        );
    }
    assert_eq!(client.read_v1(peer, &owner).await, blobs(&[]));
    // Control: the same write without the flag is stored.
    assert_eq!(
        client
            .request_v1(peer, Request::Put(owner.put(BLOB, now)))
            .await
            .unwrap(),
        Response::Put
    );
    assert_eq!(client.read_v1(peer, &owner).await, blobs(&[BLOB]));
}

/// A node that lists `keypair`'s peer id with `--peer`.
async fn serving_peer(keypair: &NodeKeypair) -> Served {
    let peer = format!(
        "/ip4/127.0.0.1/tcp/1/p2p/{}",
        PeerId::from(keypair.public())
    );
    let mut args = OPEN.to_vec();
    args.extend(["--peer", &peer]);
    serve_v1(&args).await
}

#[tokio::test(flavor = "multi_thread")]
async fn only_a_configured_peer_is_given_replica_treatment() {
    let keypair = crate::common::test_node_keypair();
    let node = serving_peer(&keypair).await;
    let mut peer_node = TestClient::with_keypair(&keypair);
    let to_node = peer_node.connect(&node.addr).await;
    let owner = registered(&mut peer_node, to_node).await;
    let now = now_ms(&node);
    let late = owner.put(BLOB, now - 10 * WINDOW_MS);

    // The peer's replica is stored although its timestamp is far in the past.
    assert_eq!(
        peer_node.request_v1(to_node, replica(&late)).await.unwrap(),
        Response::Put
    );
    // The same bytes without the flag follow the client rules.
    assert!(matches!(
        peer_node
            .request_v1(
                to_node,
                Request::Put(owner.put(b"other", now - 10 * WINDOW_MS))
            )
            .await
            .unwrap(),
        Response::TimestampRefused { .. }
    ));
    // A client that is not a peer is refused the flag, whatever its proof.
    let mut client = TestClient::new();
    let to_node = client.connect(&node.addr).await;
    assert_eq!(
        client
            .request_v1(to_node, replica(&owner.put(b"third", now - 10 * WINDOW_MS)))
            .await
            .unwrap(),
        invalid()
    );
    assert_eq!(client.read_v1(to_node, &owner).await, blobs(&[BLOB]));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_timestamp_outside_the_window_is_refused_with_the_node_time() {
    let node = serve_v1(OPEN).await;
    let mut client = TestClient::new();
    let peer = client.connect(&node.addr).await;
    let owner = registered(&mut client, peer).await;
    let now = now_ms(&node);
    for timestamp_ms in [now - WINDOW_MS - 1, now + WINDOW_MS + 1] {
        assert_eq!(
            client
                .request_v1(peer, Request::Put(owner.put(BLOB, timestamp_ms)))
                .await
                .unwrap(),
            Response::TimestampRefused { node_time_ms: now }
        );
    }
    // The edges of the window are inside it.
    for timestamp_ms in [now - WINDOW_MS, now + WINDOW_MS] {
        assert_eq!(
            client
                .request_v1(
                    peer,
                    Request::Put(owner.put(&timestamp_ms.to_be_bytes(), timestamp_ms))
                )
                .await
                .unwrap(),
            Response::Put
        );
    }
    // The node's clock moves: a proof that was fresh is now stale.
    let put = owner.put(BLOB, now_ms(&node));
    node.clock.advance(Duration::from_secs(301));
    assert!(matches!(
        client.request_v1(peer, Request::Put(put)).await.unwrap(),
        Response::TimestampRefused { .. }
    ));
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unknown_mailbox_and_a_bad_proof_get_the_same_denied_over_the_wire() {
    let node = serve_v1(OPEN).await;
    let mut client = TestClient::new();
    let peer = client.connect(&node.addr).await;
    let owner = registered(&mut client, peer).await;
    let now = now_ms(&node);
    let unknown = Owner::new();
    let by_another_key = owner.put_signed_by(&fresh_write_key(), BLOB, now);
    let mut for_another_blob = owner.put(BLOB, now);
    for_another_blob.blob = b"another blob".to_vec();
    for put in [unknown.put(BLOB, now), by_another_key, for_another_blob] {
        assert_eq!(
            client.request_v1(peer, Request::Put(put)).await.unwrap(),
            denied()
        );
    }
    assert_eq!(client.read_v1(peer, &owner).await, blobs(&[]));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_write_key_replaced_by_a_rotation_is_denied_and_the_new_key_is_stored() {
    let node = serve_v1(OPEN).await;
    let mut client = TestClient::new();
    let peer = client.connect(&node.addr).await;
    let mut owner = registered(&mut client, peer).await;
    let now = now_ms(&node);
    let signed_before = owner.put(b"before", now);
    owner.rotate_write_key();
    assert_eq!(
        client
            .request_v1(peer, register_request(&owner.record(2)))
            .await
            .unwrap(),
        Response::Register
    );
    assert_eq!(
        client
            .request_v1(peer, Request::Put(signed_before))
            .await
            .unwrap(),
        denied()
    );
    assert_eq!(client.read_v1(peer, &owner).await, blobs(&[]));
    assert_eq!(
        client
            .request_v1(peer, Request::Put(owner.put(b"after", now)))
            .await
            .unwrap(),
        Response::Put
    );
    assert_eq!(client.read_v1(peer, &owner).await, blobs(&[b"after"]));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_put_below_the_confirm_floor_is_denied_and_one_in_the_confirmed_set_is_answered_as_applied()
 {
    let confirms = Arc::new(MemoryConfirmState::new());
    let node = serve_v1_with(OPEN, confirms.clone()).await;
    let mut client = TestClient::new();
    let peer = client.connect(&node.addr).await;
    let owner = registered(&mut client, peer).await;
    let now = now_ms(&node);
    confirms.confirm(&owner.id(), now, BlobDigest::of(b"confirmed"));

    assert_eq!(
        client
            .request_v1(peer, Request::Put(owner.put(BLOB, now - 1)))
            .await
            .unwrap(),
        denied()
    );
    // A confirmed digest is answered as a held blob's retry is, and not stored,
    // so a replaying relay gets no read receipt.
    assert_eq!(
        client
            .request_v1(peer, Request::Put(owner.put(b"confirmed", now)))
            .await
            .unwrap(),
        Response::Put
    );
    assert_eq!(client.read_v1(peer, &owner).await, blobs(&[]));
    assert_eq!(
        client
            .request_v1(peer, Request::Put(owner.put(BLOB, now)))
            .await
            .unwrap(),
        Response::Put
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_full_mailbox_tells_its_writer_and_nobody_else_and_deletes_nothing() {
    let mut args = OPEN.to_vec();
    // The intro queues divide the blob cap too: a cap of 2 needs a divisor of 2.
    args.extend([
        "--max-blobs-per-mailbox",
        "2",
        "--intro-prefix-queue-divisor",
        "2",
    ]);
    let node = serve_v1(&args).await;
    let mut client = TestClient::new();
    let peer = client.connect(&node.addr).await;
    let owner = registered(&mut client, peer).await;
    let now = now_ms(&node);
    for blob in [&b"one"[..], b"two"] {
        assert_eq!(
            client
                .request_v1(peer, Request::Put(owner.put(blob, now)))
                .await
                .unwrap(),
            Response::Put
        );
    }
    let forged = owner.put_signed_by(&fresh_write_key(), b"three", now);
    assert_eq!(
        client.request_v1(peer, Request::Put(forged)).await.unwrap(),
        denied()
    );
    assert_eq!(
        client
            .request_v1(peer, Request::Put(owner.put(b"three", now)))
            .await
            .unwrap(),
        Response::Error(ErrorCode::QuotaExceeded)
    );
    assert_eq!(node.store.blob_count(&owner.id()).unwrap(), 2);
    assert_eq!(client.read_v1(peer, &owner).await, blobs(&[b"one", b"two"]));
}

/// Four of these are the 1 MiB that one mailbox gets below.
const LARGEST_BLOB: usize = 262_144;

/// A blob of the largest bucket that differs from every other `n`.
fn largest_blob(n: u8) -> Vec<u8> {
    vec![n; LARGEST_BLOB]
}

#[tokio::test(flavor = "multi_thread")]
async fn a_writer_at_its_byte_cap_is_refused_and_another_mailbox_still_accepts() {
    // Four slots over 4 MiB: every mailbox may hold 1 MiB. Half of the total is the
    // largest handle share, and it must hold the room of one account (1.4 MiB).
    // The intro budget is its own and may not go below 16 MiB.
    let args = vec![
        "--mailbox-admission",
        "open",
        "--max-mailboxes",
        "4",
        "--max-total-bytes",
        "4194304",
        "--max-handle-share-percent",
        "50",
        "--intro-budget-bytes",
        "16777216",
    ];
    let node = serve_v1(&args).await;
    let mut client = TestClient::new();
    let peer = client.connect(&node.addr).await;
    let owner = registered(&mut client, peer).await;
    let other = registered(&mut client, peer).await;
    let now = now_ms(&node);
    for n in 0..4 {
        assert_eq!(
            client
                .request_v1(peer, Request::Put(owner.put(&largest_blob(n), now)))
                .await
                .unwrap(),
            Response::Put
        );
    }
    // The proof is checked before the cap: a forged write to the full mailbox
    // is DENIED, never QUOTA_EXCEEDED, so the cap tells a stranger nothing.
    let forged = owner.put_signed_by(&fresh_write_key(), &largest_blob(4), now);
    assert_eq!(
        client.request_v1(peer, Request::Put(forged)).await.unwrap(),
        denied()
    );
    // The real writer is refused, and nothing is deleted.
    assert_eq!(
        client
            .request_v1(peer, Request::Put(owner.put(&largest_blob(4), now)))
            .await
            .unwrap(),
        Response::Error(ErrorCode::QuotaExceeded)
    );
    assert_eq!(node.store.blob_count(&owner.id()).unwrap(), 4);
    // The other mailbox still has its whole share.
    for n in 10..14 {
        assert_eq!(
            client
                .request_v1(peer, Request::Put(other.put(&largest_blob(n), now)))
                .await
                .unwrap(),
            Response::Put
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn every_request_the_protocol_refuses_is_answered_invalid_and_the_connection_goes_on() {
    let node = serve_v1(OPEN).await;
    let mut raw = RawClient::new();
    let peer = raw.connect(&node.addr).await;
    let mailbox_id = Owner::new().id();

    // MailboxRequest { challenge (3) { purpose (1) = 3, subject (2) = 32 bytes } }
    let mut ticket_purpose = vec![0x1A, 0x24, 0x08, 0x03, 0x12, 0x20];
    ticket_purpose.extend_from_slice(&[7; 32]);
    let mut trailing_field = Request::Challenge(ChallengeRequest::MailboxRead(mailbox_id))
        .encode()
        .unwrap();
    trailing_field.extend_from_slice(&[0x78, 0x01]);
    let refused: [(&str, Vec<u8>); 5] = [
        ("not protobuf", vec![0xFF, 0xFF, 0xFF]),
        ("intro ticket purpose", ticket_purpose),
        ("not canonical", trailing_field),
        ("empty", vec![]),
        ("over the size cap", vec![0xFF; MAX_REQUEST_BYTES + 1]),
    ];
    for (what, bytes) in refused {
        assert_eq!(raw.request(peer, bytes).await.unwrap(), invalid(), "{what}");
    }
    // Control: a well-formed request on the same connection is served.
    let challenge = Request::Challenge(ChallengeRequest::MailboxRead(mailbox_id))
        .encode()
        .unwrap();
    assert!(matches!(
        raw.request(peer, challenge).await.unwrap(),
        Response::Challenge { .. }
    ));
}
