// SPDX-License-Identifier: AGPL-3.0-only
//! The intro requests of `/pigeon/mailbox/1` over a real libp2p connection
//! (PS-515): a stranger and the device are two separate peers on loopback TCP,
//! the node is wired by the production function, and the records and proofs are
//! real. The rules with every adapter are `tests/integration/intro_node.rs`; here the
//! requests travel through the codec, the connection gate and the request
//! limiter, so the requester the service sees is the source prefix of a real
//! connection.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111): a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::common;

use common::{
    TestClient,
    intro_node::{
        INTRO_BLOB_BYTES, IntroNode, denied, put_request, read_challenge_request, read_request,
        reserve_request,
    },
    peer_of,
    records::{Account, Device},
};
use pigeon_node::intro::blob_name::intro_blob_name;
use pigeon_node::store::MailboxStore as _;
use pigeon_proto::{
    mailbox_id::MailboxId,
    mailbox_v1::{IntroTicket, Put, Request, Response, WriteProof},
};

fn ticket_of(response: Response) -> IntroTicket {
    match response {
        Response::ReserveIntro { ticket } => ticket,
        other => panic!("no ticket: {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stranger_on_one_connection_leaves_a_message_the_device_reads_on_another() {
    let node = IntroNode::new(&[]);
    let (account, device) = (Account::alice(), Device::new(1));
    node.make_custodian(&account, &device);
    let served = node.serve().await;
    let node_peer = peer_of(&served.addr);

    let mut stranger = TestClient::new();
    stranger.connect(&served.addr).await;
    let ticket = ticket_of(
        stranger
            .request_v1(node_peer, reserve_request(&account, 1))
            .await
            .unwrap(),
    );
    assert_eq!(
        stranger
            .request_v1(node_peer, put_request(&account, 1, ticket, 0x77))
            .await
            .unwrap(),
        Response::PutIntro
    );
    // The ticket was single-use.
    assert_eq!(
        stranger
            .request_v1(node_peer, put_request(&account, 1, ticket, 0x78))
            .await
            .unwrap(),
        denied()
    );

    let mut owner = TestClient::new();
    owner.connect(&served.addr).await;
    let nonce = match owner
        .request_v1(node_peer, read_challenge_request(&account, &device))
        .await
        .unwrap()
    {
        Response::Challenge { nonce } => nonce,
        other => panic!("no challenge: {other:?}"),
    };
    let node_peer = owner.authenticated_peer(node_peer);
    let proof = account.intro_read_proof(&device, 1, &node_peer, &nonce);
    assert_eq!(
        owner
            .request_v1(node_peer, read_request(&account, 1, proof, nonce))
            .await
            .unwrap(),
        Response::ReadIntro {
            blobs: vec![vec![0x77; INTRO_BLOB_BYTES]],
            names: vec![intro_blob_name(&[0x77; INTRO_BLOB_BYTES])],
        }
    );
    // The stranger cannot read it, with a proof of its own key or none.
    let nonce = match stranger
        .request_v1(node_peer, read_challenge_request(&account, &device))
        .await
        .unwrap()
    {
        Response::Challenge { nonce } => nonce,
        other => panic!("no challenge: {other:?}"),
    };
    let forged = account.intro_read_proof(&Device::new(1), 1, &node_peer, &nonce);
    assert_eq!(
        stranger
            .request_v1(node_peer, read_request(&account, 1, forged, nonce))
            .await
            .unwrap(),
        denied()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn every_refusal_of_reserve_and_put_has_the_same_answer_over_the_wire() {
    let node = IntroNode::new(&[]);
    let (account, device) = (Account::alice(), Device::new(1));
    node.make_custodian(&account, &device);
    let unknown = Account::bob();
    let served = node.serve().await;
    let node_peer = peer_of(&served.addr);
    let mut client = TestClient::new();
    client.connect(&served.addr).await;

    // Not a device of the account, an unknown account.
    for request in [reserve_request(&account, 2), reserve_request(&unknown, 1)] {
        assert_eq!(
            client.request_v1(node_peer, request).await.unwrap(),
            denied()
        );
    }
    // A ticket nobody issued.
    assert_eq!(
        client
            .request_v1(
                node_peer,
                put_request(&account, 1, IntroTicket::new([9; 32]), 0x01)
            )
            .await
            .unwrap(),
        denied()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_limiter_counts_the_source_prefix_of_the_connection_not_the_peer_id() {
    let node = IntroNode::new(&[]);
    let (account, device) = (Account::alice(), Device::new(1));
    node.make_custodian(&account, &device);
    let served = node.serve().await;
    let node_peer = peer_of(&served.addr);

    // The burst of one requester for one device is 5 by default. Five tickets
    // from one peer, then a new peer id on the same loopback prefix gets none.
    let mut first = TestClient::new();
    first.connect(&served.addr).await;
    for _ in 0..5 {
        assert!(matches!(
            first
                .request_v1(node_peer, reserve_request(&account, 1))
                .await
                .unwrap(),
            Response::ReserveIntro { .. }
        ));
    }
    let mut second = TestClient::new();
    second.connect(&served.addr).await;
    assert_eq!(
        second
            .request_v1(node_peer, reserve_request(&account, 1))
            .await
            .unwrap(),
        denied()
    );
}

/// The start of the intro node's clock, in milliseconds.
const NODE_TIME_MS: u64 = 1_800_000_000_000;

#[tokio::test(flavor = "multi_thread")]
async fn a_put_without_a_valid_proof_is_denied_and_stores_nothing_with_the_intro_service_wired() {
    let node = IntroNode::new(&[]);
    let (account, device) = (Account::alice(), Device::new(1));
    node.make_custodian(&account, &device);
    let served = node.serve().await;
    let node_peer = peer_of(&served.addr);
    let mailbox_id = MailboxId::new([5; 32]);
    let mut client = TestClient::new();
    client.connect(&served.addr).await;

    let put = Request::Put(Put {
        mailbox_id,
        blob: vec![1; 64],
        replica: false,
        proof: WriteProof {
            timestamp_ms: NODE_TIME_MS,
            signature: [7; 64],
        },
    });
    assert_eq!(client.request_v1(node_peer, put).await.unwrap(), denied());
    assert_eq!(served.node.store.blob_count(&mailbox_id).unwrap(), 0);
    // The intro service is wired and answers: the refusal is of `Put` alone.
    assert!(matches!(
        client
            .request_v1(node_peer, reserve_request(&account, 1))
            .await
            .unwrap(),
        Response::ReserveIntro { .. }
    ));
}
