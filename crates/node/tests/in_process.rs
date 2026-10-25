// SPDX-License-Identifier: AGPL-3.0-only
//! The serving side of criterion 1 with two in-process nodes, over TCP and
//! over QUIC, using a test-only `MailboxAuth` that accepts one proof.
//!
//! The `Get` that succeeds here goes through the same `MailboxAuth` port as in
//! production; the test implementation is not compiled into the binary.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111): a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::Arc;

use clap::Parser as _;
use common::{TestClient, WAIT, mailbox_owner::seed_blob, peer_of, random_mailbox};
use libp2p::Multiaddr;
use pigeon_node::{
    auth::{AuthDecision, DenyAll, GetAuthRequest, MailboxAuth},
    config::{Config, parse_peer_addr},
    node::{Node, NodeEvent},
    store::{MailboxStore, MemoryMailboxStore, PutOutcome, StoreLimits},
};
use pigeon_proto::{
    challenge::ChallengeNonce,
    mailbox::{ErrorCode, Get, MailboxId, Put, Request, Response},
};
use tokio::sync::{mpsc, oneshot};

const LIMITS: StoreLimits = StoreLimits {
    max_total_bytes: 1 << 20,
    max_blobs_per_mailbox: 100,
};

/// Allows the one proof it was built with.
struct AllowProof(Vec<u8>);

impl MailboxAuth for AllowProof {
    fn issue_challenge(&self, _: &MailboxId, _: &libp2p::PeerId) -> Option<ChallengeNonce> {
        Some(ChallengeNonce::new([1; 32]))
    }

    fn authorize_get(&self, request: &GetAuthRequest<'_>) -> AuthDecision {
        if request.auth_proof == self.0 {
            AuthDecision::Allow
        } else {
            AuthDecision::Deny
        }
    }
}

struct Running {
    addr: Multiaddr,
    store: Arc<MemoryMailboxStore>,
    _stop: oneshot::Sender<()>,
}

/// Starts a node on `listen` and returns once it reports its address.
async fn start(
    listen: &str,
    peer: Option<&Multiaddr>,
    auth: Arc<dyn MailboxAuth>,
) -> (Running, mpsc::UnboundedReceiver<NodeEvent>) {
    let mut args = vec!["pigeon-node", "--listen", listen];
    let peer_text = peer.map(ToString::to_string);
    if let Some(text) = &peer_text {
        args.extend(["--peer", text]);
    }
    let mut config = Config::try_parse_from(args).unwrap();
    config.redial_secs = 1;
    let store = Arc::new(MemoryMailboxStore::new(LIMITS));
    let node = Node::new(&config, store.clone(), auth).unwrap();
    let (stop, stopped) = oneshot::channel::<()>();
    let (events, mut report) = mpsc::unbounded_channel();
    tokio::spawn(node.run(
        async move {
            let _ = stopped.await;
        },
        events,
    ));
    let addr = loop {
        if let NodeEvent::Listening(addr) = tokio::time::timeout(WAIT, report.recv())
            .await
            .unwrap()
            .unwrap()
        {
            break addr;
        }
    };
    (
        Running {
            addr,
            store,
            _stop: stop,
        },
        report,
    )
}

fn get(mailbox: MailboxId, auth_proof: &[u8]) -> Request {
    Request::Get(Get {
        mailbox_id: mailbox,
        auth_proof: auth_proof.to_vec(),
        challenge_nonce: ChallengeNonce::new([1; 32]),
    })
}

fn denied() -> Response {
    Response::Error(ErrorCode::Denied)
}

/// Blobs held by the store of B are served through its `MailboxAuth` port, only
/// with the right proof; A, which rejects every `Get`, serves none.
async fn served_through_the_auth_port(listen: &str) {
    let proof = b"proof-of-test".to_vec();
    let (node_b, _events_b) = start(listen, None, Arc::new(AllowProof(proof.clone()))).await;
    let (node_a, _events_a) = start(listen, None, Arc::new(DenyAll)).await;
    let mailbox = random_mailbox();
    let blobs: Vec<Vec<u8>> = vec![vec![1; 100], vec![2; 5000], vec![3; 65536]];
    for blob in &blobs {
        assert_eq!(
            seed_blob(node_b.store.as_ref(), &mailbox, blob),
            PutOutcome::Stored
        );
        assert_eq!(
            seed_blob(node_a.store.as_ref(), &mailbox, blob),
            PutOutcome::Stored
        );
    }

    let mut client = TestClient::new();
    let to_a = client.connect(&node_a.addr).await;
    assert_eq!(
        client.request(to_a, get(mailbox, &proof)).await.unwrap(),
        denied()
    );
    let to_b = client.connect(&node_b.addr).await;
    assert_eq!(to_b, peer_of(&node_b.addr));
    assert_eq!(
        client.request(to_b, get(mailbox, &proof)).await.unwrap(),
        Response::Get { blobs }
    );
    assert_eq!(
        client.request(to_b, get(mailbox, b"wrong")).await.unwrap(),
        denied()
    );
    // Reading is non-destructive.
    assert_eq!(node_b.store.blob_count(&mailbox).unwrap(), 3);
}

/// A `Put` carries no write proof, so the node denies it, stores nothing and
/// replicates nothing, whether it comes as a client write or as a replica
/// (ADR 0021 sections 2.5, 2.6 and 2.12).
async fn put_is_denied_and_nothing_is_replicated(listen: &str) {
    let proof = b"proof-of-test".to_vec();
    let (node_b, _events_b) = start(listen, None, Arc::new(AllowProof(proof.clone()))).await;
    let peer_b = parse_peer_addr(&node_b.addr.to_string()).unwrap();
    let (node_a, mut events_a) = start(listen, Some(&peer_b.addr), Arc::new(DenyAll)).await;
    // Wait for A to be connected to B before writing.
    loop {
        if let NodeEvent::PeerConnected(peer) = tokio::time::timeout(WAIT, events_a.recv())
            .await
            .unwrap()
            .unwrap()
        {
            assert_eq!(peer, peer_b.peer_id);
            break;
        }
    }

    let mailbox = random_mailbox();
    let mut client = TestClient::new();
    let to_a = client.connect(&node_a.addr).await;
    let to_b = client.connect(&node_b.addr).await;
    for (node, replica) in [(to_a, false), (to_a, true), (to_b, false), (to_b, true)] {
        let put = Request::Put(Put {
            mailbox_id: mailbox,
            blob: vec![1; 100],
            replica,
        });
        assert_eq!(client.request(node, put).await.unwrap(), denied());
    }
    // Give a replica the time it would need to arrive.
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    assert_eq!(node_a.store.blob_count(&mailbox).unwrap(), 0);
    assert_eq!(node_b.store.blob_count(&mailbox).unwrap(), 0);
    // The right proof on B reads an empty mailbox: the `Put`s left no blob.
    assert_eq!(
        client.request(to_b, get(mailbox, &proof)).await.unwrap(),
        Response::Get { blobs: vec![] }
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn blobs_are_served_through_the_auth_port_over_tcp() {
    served_through_the_auth_port("/ip4/127.0.0.1/tcp/0").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn blobs_are_served_through_the_auth_port_over_quic() {
    served_through_the_auth_port("/ip4/127.0.0.1/udp/0/quic-v1").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_v0_put_is_denied_and_nothing_is_replicated_over_tcp() {
    put_is_denied_and_nothing_is_replicated("/ip4/127.0.0.1/tcp/0").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_v0_put_is_denied_and_nothing_is_replicated_over_quic() {
    put_is_denied_and_nothing_is_replicated("/ip4/127.0.0.1/udp/0/quic-v1").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_v0_put_into_a_full_mailbox_is_denied_and_nothing_is_deleted() {
    let mut config = Config::try_parse_from([
        "pigeon-node",
        "--listen",
        "/ip4/127.0.0.1/tcp/0",
        "--max-blobs-per-mailbox",
        "2",
    ])
    .unwrap();
    config.redial_secs = 1;
    let store = Arc::new(MemoryMailboxStore::new(config.store_limits()));
    let node = Node::new(&config, store.clone(), Arc::new(DenyAll)).unwrap();
    let (events, mut report) = mpsc::unbounded_channel();
    let (_stop, stopped) = oneshot::channel::<()>();
    tokio::spawn(node.run(
        async move {
            let _ = stopped.await;
        },
        events,
    ));
    let addr = loop {
        if let NodeEvent::Listening(addr) = report.recv().await.unwrap() {
            break addr;
        }
    };
    let mailbox = random_mailbox();
    let mut client = TestClient::new();
    let peer = client.connect(&addr).await;
    for blob in [1, 2] {
        assert_eq!(
            seed_blob(store.as_ref(), &mailbox, &[blob; 10]),
            PutOutcome::Stored
        );
    }
    for blob in [3, 4] {
        let put = Request::Put(Put {
            mailbox_id: mailbox,
            blob: vec![blob; 10],
            replica: false,
        });
        assert_eq!(client.request(peer, put).await.unwrap(), denied());
    }
    assert_eq!(store.blob_count(&mailbox).unwrap(), 2);
    assert_eq!(
        store.get(&mailbox, 10, 1 << 20).unwrap(),
        vec![vec![1; 10], vec![2; 10]]
    );
}
