// SPDX-License-Identifier: AGPL-3.0-only
//! `Register` and `Get` on `/pigeon/mailbox/1` behind a real in-process node,
//! over libp2p, with real mailbox keys, real `XEdDSA` proofs, a real `SQLite`
//! file and a clock the test moves by hand (ADR 0021 sections 2.3 and 2.4).
//!
//! The rules themselves are unit tests in `read_auth/tests.rs`,
//! `mailbox_v1/tests.rs`, `registry/tests.rs` and `registration/tests.rs`; here
//! they meet the network: the one-time challenge, its expiry, its binding to
//! the authenticated peer and to this node, the one answer for every refusal,
//! the tombstone and the rotation to the next version, and the challenge flood
//! over a few connections.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111): a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::time::Duration;

use common::{
    TestClient,
    mailbox_owner::{Owner, register_request},
    served::{OPEN, Served, serve_v1},
};
use libp2p::PeerId;
use pigeon_node::{registry::MailboxRegistry as _, store::MailboxStore as _};
use pigeon_proto::{
    challenge::ChallengeNonce,
    mailbox::MailboxId,
    mailbox_v1::{
        ChallengeRequest, ErrorCode, Get, Put, RegistrationRecord, Request, Response, WriteProof,
    },
};

const BLOB: [u8; 10] = [7; 10];

/// The default time to live of a challenge (`--challenge-ttl-secs`).
const DEFAULT_TTL: Duration = Duration::from_secs(30);
/// One second before it.
const JUST_BEFORE_TTL: Duration = Duration::from_secs(29);

fn denied() -> Response {
    Response::Error(ErrorCode::Denied)
}

fn the_blob() -> Response {
    Response::Get {
        blobs: vec![BLOB.to_vec()],
    }
}

/// A registered mailbox that holds one blob.
async fn registered_with_a_blob(node: &Served, client: &mut TestClient, peer: PeerId) -> Owner {
    let owner = Owner::new();
    let registered = client
        .request_v1(peer, register_request(&owner.record(1)))
        .await
        .unwrap();
    assert_eq!(registered, Response::Register);
    node.store.put(&owner.id(), &BLOB).unwrap();
    owner
}

#[tokio::test(flavor = "multi_thread")]
async fn a_registered_mailbox_is_read_with_a_signed_get() {
    let node = serve_v1(OPEN).await;
    let mut client = TestClient::new();
    let peer = client.connect(&node.addr).await;
    let owner = registered_with_a_blob(&node, &mut client, peer).await;
    assert_eq!(client.read_v1(peer, &owner).await, the_blob());
    // Reading does not delete (spec §4.5): a second read, a second challenge.
    assert_eq!(client.read_v1(peer, &owner).await, the_blob());
}

#[tokio::test(flavor = "multi_thread")]
async fn registering_the_same_record_twice_answers_registered_both_times() {
    let node = serve_v1(OPEN).await;
    let mut client = TestClient::new();
    let peer = client.connect(&node.addr).await;
    let record = register_request(&Owner::new().record(1));
    for _ in 0..2 {
        assert_eq!(
            client.request_v1(peer, record.clone()).await.unwrap(),
            Response::Register
        );
    }
    assert_eq!(node.store.mailbox_count().unwrap(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_node_that_does_not_allow_new_mailboxes_registers_nobody() {
    let node = serve_v1(&[]).await;
    let mut client = TestClient::new();
    let peer = client.connect(&node.addr).await;
    let owner = Owner::new();
    assert_eq!(
        client
            .request_v1(peer, register_request(&owner.record(1)))
            .await
            .unwrap(),
        Response::Error(ErrorCode::RegistrationClosed)
    );
    assert_eq!(node.store.mailbox_count().unwrap(), 0);
    assert_eq!(client.read_v1(peer, &owner).await, denied());
}

#[tokio::test(flavor = "multi_thread")]
async fn over_the_mailbox_quota_registration_is_an_explicit_error_and_nothing_is_evicted() {
    let node = serve_v1(OPEN).await;
    let mut client = TestClient::new();
    let peer = client.connect(&node.addr).await;
    let held = [Owner::new(), Owner::new()];
    for owner in &held {
        assert_eq!(
            client
                .request_v1(peer, register_request(&owner.record(1)))
                .await
                .unwrap(),
            Response::Register
        );
    }
    let extra = Owner::new();
    assert_eq!(
        client
            .request_v1(peer, register_request(&extra.record(1)))
            .await
            .unwrap(),
        Response::Error(ErrorCode::QuotaExceeded)
    );
    assert_eq!(node.store.registration(&extra.id()).unwrap(), None);
    for owner in &held {
        assert_eq!(
            client.read_v1(peer, owner).await,
            Response::Get { blobs: vec![] }
        );
    }
    // A new version of a held mailbox is not a new mailbox: no quota applies.
    assert_eq!(
        client
            .request_v1(peer, register_request(&held[0].record(2)))
            .await
            .unwrap(),
        Response::Register
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_signed_get_answered_in_time_is_served_and_after_the_time_to_live_is_denied() {
    let node = serve_v1(OPEN).await;
    let mut client = TestClient::new();
    let peer = client.connect(&node.addr).await;
    let owner = registered_with_a_blob(&node, &mut client, peer).await;

    let nonce = client.challenge_v1(peer, owner.id()).await;
    let get = owner.get(&peer, nonce);
    // One second before the challenge expires.
    node.clock.advance(JUST_BEFORE_TTL);
    assert_eq!(client.request_v1(peer, get).await.unwrap(), the_blob());

    let nonce = client.challenge_v1(peer, owner.id()).await;
    let get = owner.get(&peer, nonce);
    node.clock.advance(DEFAULT_TTL);
    assert_eq!(client.request_v1(peer, get).await.unwrap(), denied());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_challenge_is_single_use_and_a_failed_attempt_spends_it() {
    let node = serve_v1(OPEN).await;
    let mut client = TestClient::new();
    let peer = client.connect(&node.addr).await;
    let owner = registered_with_a_blob(&node, &mut client, peer).await;

    let nonce = client.challenge_v1(peer, owner.id()).await;
    let get = owner.get(&peer, nonce);
    assert_eq!(
        client.request_v1(peer, get.clone()).await.unwrap(),
        the_blob()
    );
    assert_eq!(client.request_v1(peer, get).await.unwrap(), denied());

    // A wrong proof burns the challenge: the right proof for it is too late.
    let nonce = client.challenge_v1(peer, owner.id()).await;
    let wrong = Owner::new().get(&peer, nonce);
    let Request::Get(wrong) = wrong else {
        unreachable!("get builds a Get");
    };
    let wrong = Request::Get(Get {
        mailbox_id: owner.id(),
        ..wrong
    });
    assert_eq!(client.request_v1(peer, wrong).await.unwrap(), denied());
    assert_eq!(
        client
            .request_v1(peer, owner.get(&peer, nonce))
            .await
            .unwrap(),
        denied()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_challenge_issued_to_one_peer_cannot_be_used_by_another() {
    let node = serve_v1(OPEN).await;
    let mut owner_client = TestClient::new();
    let owner_peer = owner_client.connect(&node.addr).await;
    let owner = registered_with_a_blob(&node, &mut owner_client, owner_peer).await;
    let mut thief = TestClient::new();
    let thief_peer = thief.connect(&node.addr).await;

    let nonce = owner_client.challenge_v1(owner_peer, owner.id()).await;
    // The thief has the nonce and a perfect proof, but is another peer.
    let get = owner.get(&owner_peer, nonce);
    assert_eq!(
        thief.request_v1(thief_peer, get.clone()).await.unwrap(),
        denied()
    );
    // The refusal did not spend it: the owner still reads with the same nonce.
    assert_eq!(
        owner_client.request_v1(owner_peer, get).await.unwrap(),
        the_blob()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_proof_built_for_another_node_is_denied() {
    let node = serve_v1(OPEN).await;
    let mut client = TestClient::new();
    let peer = client.connect(&node.addr).await;
    let owner = registered_with_a_blob(&node, &mut client, peer).await;
    let nonce = client.challenge_v1(peer, owner.id()).await;
    // The reader signed for a node it did not connect to.
    let other_node = PeerId::random();
    assert_ne!(other_node, peer);
    assert_eq!(
        client
            .request_v1(peer, owner.get(&other_node, nonce))
            .await
            .unwrap(),
        denied()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_signature_of_the_mailbox_key_under_another_domain_does_not_read() {
    let node = serve_v1(OPEN).await;
    let mut client = TestClient::new();
    let peer = client.connect(&node.addr).await;
    let owner = registered_with_a_blob(&node, &mut client, peer).await;
    let nonce = client.challenge_v1(peer, owner.id()).await;
    // The key's own registration signature, a valid `XEdDSA` signature under
    // `pigeon.mailbox-keys.v1`, offered as the read proof.
    let get = Request::Get(Get {
        mailbox_id: owner.id(),
        auth_proof: *owner.record(2).signature().as_bytes(),
        challenge_nonce: nonce,
    });
    assert_eq!(client.request_v1(peer, get).await.unwrap(), denied());
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unknown_mailbox_gets_a_challenge_and_the_same_denial_as_a_bad_proof() {
    let node = serve_v1(OPEN).await;
    let mut client = TestClient::new();
    let peer = client.connect(&node.addr).await;
    let known = registered_with_a_blob(&node, &mut client, peer).await;
    let unknown = Owner::new();

    // An unknown mailbox is issued a challenge like any other...
    let nonce = client.challenge_v1(peer, unknown.id()).await;
    // ...and answers a perfect proof of its would-be key like a bad proof.
    let from_unknown = client
        .request_v1(peer, unknown.get(&peer, nonce))
        .await
        .unwrap();
    let nonce = client.challenge_v1(peer, known.id()).await;
    let wrong = Request::Get(Get {
        mailbox_id: known.id(),
        auth_proof: [0x5A; 64],
        challenge_nonce: nonce,
    });
    let from_known = client.request_v1(peer, wrong).await.unwrap();
    assert_eq!(from_unknown, denied());
    assert_eq!(from_known, from_unknown);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_get_with_a_nonce_the_node_never_issued_is_denied() {
    let node = serve_v1(OPEN).await;
    let mut client = TestClient::new();
    let peer = client.connect(&node.addr).await;
    let owner = registered_with_a_blob(&node, &mut client, peer).await;
    let invented = ChallengeNonce::new([0x42; 32]);
    assert_eq!(
        client
            .request_v1(peer, owner.get(&peer, invented))
            .await
            .unwrap(),
        denied()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn every_refusal_of_a_record_has_the_one_denied_answer() {
    let node = serve_v1(&["--allow-new-mailboxes", "--max-mailboxes", "4"]).await;
    let mut client = TestClient::new();
    let peer = client.connect(&node.addr).await;
    let owner = Owner::new();
    let current = owner.record(5);
    assert_eq!(
        client
            .request_v1(peer, register_request(&current))
            .await
            .unwrap(),
        Response::Register
    );

    // Below the floor, the held version with other bytes, and a signature of
    // another key (on a held and on an unknown mailbox) all look the same.
    let Request::Register(forged_base) = register_request(&owner.record(6)) else {
        unreachable!("register_request builds a Register");
    };
    let Request::Register(unknown_base) = register_request(&Owner::new().record(1)) else {
        unreachable!("register_request builds a Register");
    };
    let signature_of_another_key = |version: u64| {
        let Request::Register(other) = register_request(&Owner::new().record(version)) else {
            unreachable!("register_request builds a Register");
        };
        other.signature
    };
    let refused = [
        register_request(&owner.record(4)),
        register_request(&owner.record(5)),
        Request::Register(RegistrationRecord {
            signature: signature_of_another_key(6),
            ..forged_base
        }),
        Request::Register(RegistrationRecord {
            signature: signature_of_another_key(1),
            ..unknown_base
        }),
    ];
    for request in refused {
        assert_eq!(client.request_v1(peer, request).await.unwrap(), denied());
    }
    // None of them changed what the node holds.
    assert_eq!(node.store.registration(&owner.id()).unwrap(), Some(current));
    assert_eq!(node.store.mailbox_count().unwrap(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn after_a_removal_the_old_record_is_refused_and_the_owner_rotates_to_the_next_version() {
    let node = serve_v1(OPEN).await;
    let mut client = TestClient::new();
    let peer = client.connect(&node.addr).await;
    let owner = Owner::new();
    let original = owner.record(3);
    assert_eq!(
        client
            .request_v1(peer, register_request(&original))
            .await
            .unwrap(),
        Response::Register
    );
    node.store.put(&owner.id(), &BLOB).unwrap();
    assert!(node.store.remove(&owner.id()).unwrap());

    // The removed record, its own bytes included, is refused with the answer
    // of every other refusal; the mailbox reads as unknown.
    assert_eq!(
        client
            .request_v1(peer, register_request(&original))
            .await
            .unwrap(),
        denied()
    );
    assert_eq!(client.read_v1(peer, &owner).await, denied());
    // The owner submits version + 1 and reads again.
    assert_eq!(
        client
            .request_v1(peer, register_request(&owner.record(4)))
            .await
            .unwrap(),
        Response::Register
    );
    assert_eq!(client.read_v1(peer, &owner).await, the_blob());
}

#[tokio::test(flavor = "multi_thread")]
async fn put_and_intro_requests_are_denied_on_the_wire_until_they_are_served() {
    let node = serve_v1(OPEN).await;
    let mut client = TestClient::new();
    let peer = client.connect(&node.addr).await;
    let owner = registered_with_a_blob(&node, &mut client, peer).await;
    let put = Request::Put(Put {
        mailbox_id: owner.id(),
        blob: vec![1; 10],
        replica: false,
        proof: WriteProof {
            timestamp_ms: 1,
            signature: [7; 64],
        },
    });
    assert_eq!(client.request_v1(peer, put).await.unwrap(), denied());
    assert_eq!(node.store.blob_count(&owner.id()).unwrap(), 1);
    let intro_read = Request::Challenge(ChallengeRequest::IntroRead(
        pigeon_proto::mailbox_v1::IntroQueueKey::new([9; 32]),
    ));
    assert_eq!(client.request_v1(peer, intro_read).await.unwrap(), denied());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_peer_over_its_challenge_budget_loses_only_its_own_old_challenges() {
    let node = serve_v1(&[
        "--allow-new-mailboxes",
        "--max-mailboxes",
        "2",
        "--max-challenges-per-peer",
        "2",
    ])
    .await;
    let mut flooder = TestClient::new();
    let flooder_peer = flooder.connect(&node.addr).await;
    let mut reader = TestClient::new();
    let reader_peer = reader.connect(&node.addr).await;
    let owner = registered_with_a_blob(&node, &mut reader, reader_peer).await;

    let first = flooder.challenge_v1(flooder_peer, owner.id()).await;
    for _ in 0..10 {
        flooder.challenge_v1(flooder_peer, owner.id()).await;
    }
    // The flooder's first challenge fell out of its own two-challenge budget.
    assert_eq!(
        flooder
            .request_v1(flooder_peer, owner.get(&flooder_peer, first))
            .await
            .unwrap(),
        denied()
    );
    // Another peer's challenge is untouched by the flooder's per-peer budget.
    assert_eq!(reader.read_v1(reader_peer, &owner).await, the_blob());
}

/// Fresh identities over a few connections ask for far more challenges than the
/// node holds, while a reader whose challenge is the oldest of all still reads.
///
/// An identity is one authenticated connection, so a few connections are a few
/// identities: each is held to its per-peer budget, and together they overflow
/// the total limit of 8. The old rule (drop the oldest overall) would have
/// dropped the reader's challenge at the first overflow.
#[tokio::test(flavor = "multi_thread")]
async fn a_reader_still_reads_while_fresh_identities_flood_challenges_over_few_connections() {
    const FLOODERS: usize = 5;
    const ASKS_EACH: usize = 40;
    // The request rate is raised far above the flood so that this test shows
    // the challenge book on its own; `tests/limits.rs` shows the rate limit.
    let node = serve_v1(&[
        "--allow-new-mailboxes",
        "--max-mailboxes",
        "2",
        "--max-challenges",
        "8",
        "--max-challenges-per-peer",
        "4",
        "--requests-per-second",
        "100000",
        "--request-burst",
        "100000",
    ])
    .await;
    let mut reader = TestClient::new();
    let reader_peer = reader.connect(&node.addr).await;
    let owner = registered_with_a_blob(&node, &mut reader, reader_peer).await;
    // The reader's challenge is issued first, so it is the oldest in the node.
    let readers_nonce = reader.challenge_v1(reader_peer, owner.id()).await;

    let mut flooders: Vec<(TestClient, PeerId)> = Vec::new();
    for _ in 0..FLOODERS {
        let mut flooder = TestClient::new();
        let peer = flooder.connect(&node.addr).await;
        flooders.push((flooder, peer));
    }
    for _ in 0..ASKS_EACH {
        for (flooder, peer) in &mut flooders {
            flooder.challenge_v1(*peer, owner.id()).await;
        }
    }

    let get = owner.get(&reader_peer, readers_nonce);
    assert_eq!(
        reader.request_v1(reader_peer, get).await.unwrap(),
        the_blob()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_node_answers_the_mailbox_zero_protocol_as_before_while_it_serves_one() {
    // The v0 `Get` stays fail-closed, whatever the mailbox registry holds.
    use pigeon_proto::mailbox::{Get as GetV0, Request as RequestV0, Response as ResponseV0};
    let node = serve_v1(OPEN).await;
    let mut client = TestClient::new();
    let peer = client.connect(&node.addr).await;
    let owner = registered_with_a_blob(&node, &mut client, peer).await;
    let mailbox: MailboxId = owner.id();
    let get = RequestV0::Get(GetV0 {
        mailbox_id: mailbox,
        auth_proof: vec![0x5A; 64],
        challenge_nonce: ChallengeNonce::new([0x42; 32]),
    });
    assert_eq!(
        client.request(peer, get).await.unwrap(),
        ResponseV0::Error(pigeon_proto::mailbox::ErrorCode::Denied)
    );
}
