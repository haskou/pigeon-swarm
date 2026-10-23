// SPDX-License-Identifier: AGPL-3.0-only
//! `SignedChallengeAuth` behind a real in-process node, over the network, with
//! real `XEdDSA` keys and a clock the test moves by hand: challenge expiry, and
//! the per-peer bound on open challenges.
//!
//! The matching tests of the rules themselves (reuse, wrong key, wrong node,
//! domain prefix, malleability) are unit tests in `challenge_auth.rs`; the
//! two-process test covers the binary.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111): a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::{sync::Arc, time::Duration};

use clap::Parser as _;
use common::{TestClient, WAIT, random_mailbox, signed_get};
use libp2p::{Multiaddr, PeerId};
use pigeon_crypto::device_auth::DeviceAuthKey;
use pigeon_node::{
    challenge_auth::SignedChallengeAuth,
    config::Config,
    node::{Node, NodeEvent},
    registry::{MailboxRegistry as _, MemoryMailboxRegistry},
    store::{MailboxStore as _, MemoryMailboxStore},
};
use pigeon_platform::clock::ManualClock;
use pigeon_proto::mailbox::{ErrorCode, MailboxId, Put, Request, Response};
use tokio::sync::{mpsc, oneshot};

const BLOB: [u8; 10] = [7; 10];

/// A running node with one registered mailbox that holds one blob.
struct Served {
    addr: Multiaddr,
    mailbox: MailboxId,
    owner_key: DeviceAuthKey,
    clock: Arc<ManualClock>,
    _stop: oneshot::Sender<()>,
}

async fn serve(extra_args: &[&str]) -> Served {
    let mut args = vec!["pigeon-node", "--listen", "/ip4/127.0.0.1/tcp/0"];
    args.extend_from_slice(extra_args);
    let config = Config::try_parse_from(args).unwrap();
    config.validate().unwrap();

    let store = Arc::new(MemoryMailboxStore::new(config.store_limits()));
    let registry = Arc::new(MemoryMailboxRegistry::new());
    let mailbox = random_mailbox();
    let owner_key = DeviceAuthKey::generate().unwrap();
    registry
        .register(&mailbox, &owner_key.public_key().unwrap())
        .unwrap();
    store.put(&mailbox, &BLOB).unwrap();

    let clock = Arc::new(ManualClock::at_unix_secs(1_800_000_000));
    let auth =
        SignedChallengeAuth::new(registry, clock.clone(), config.challenge_limits()).unwrap();
    let node = Node::new(&config, store, Arc::new(auth)).unwrap();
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
    Served {
        addr,
        mailbox,
        owner_key,
        clock,
        _stop: stop,
    }
}

fn the_blob() -> Response {
    Response::Get {
        blobs: vec![BLOB.to_vec()],
    }
}

/// The default time to live of a challenge (`--challenge-ttl-secs`).
const DEFAULT_TTL: Duration = Duration::from_secs(30);

#[tokio::test(flavor = "multi_thread")]
async fn a_signed_get_answered_in_time_is_served() {
    let node = serve(&[]).await;
    let mut client = TestClient::new();
    let peer = client.connect(&node.addr).await;
    let nonce = client.challenge(peer, node.mailbox).await;
    let get = signed_get(peer, node.mailbox, &nonce, &node.owner_key);
    // One second before the challenge expires.
    node.clock.advance(Duration::from_secs(29));
    assert_eq!(client.request(peer, get).await.unwrap(), the_blob());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_signed_get_answered_after_the_time_to_live_is_denied() {
    let node = serve(&[]).await;
    let mut client = TestClient::new();
    let peer = client.connect(&node.addr).await;
    let nonce = client.challenge(peer, node.mailbox).await;
    let get = signed_get(peer, node.mailbox, &nonce, &node.owner_key);
    node.clock.advance(DEFAULT_TTL);
    assert_eq!(
        client.request(peer, get).await.unwrap(),
        Response::Error(ErrorCode::Denied)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_peer_over_its_challenge_budget_loses_only_its_own_old_challenges() {
    let node = serve(&["--max-challenges-per-peer", "2"]).await;
    let mut flooder = TestClient::new();
    let flooder_peer = flooder.connect(&node.addr).await;
    let mut reader = TestClient::new();
    let reader_peer = reader.connect(&node.addr).await;

    let first = flooder.challenge(flooder_peer, node.mailbox).await;
    for _ in 0..10 {
        flooder.challenge(flooder_peer, node.mailbox).await;
    }
    // The flooder's first challenge fell out of its own two-challenge budget.
    let get = signed_get(flooder_peer, node.mailbox, &first, &node.owner_key);
    assert_eq!(
        flooder.request(flooder_peer, get).await.unwrap(),
        Response::Error(ErrorCode::Denied)
    );
    // Another peer's challenge is untouched by the flooder's per-peer budget.
    assert_eq!(
        reader
            .read_mailbox(reader_peer, node.mailbox, &node.owner_key)
            .await,
        the_blob()
    );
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
    let node = serve(&[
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
    // The reader's challenge is issued first, so it is the oldest in the node.
    let readers_nonce = reader.challenge(reader_peer, node.mailbox).await;

    let mut flooders: Vec<(TestClient, PeerId)> = Vec::new();
    for _ in 0..FLOODERS {
        let mut flooder = TestClient::new();
        let peer = flooder.connect(&node.addr).await;
        flooders.push((flooder, peer));
    }
    for _ in 0..ASKS_EACH {
        for (flooder, peer) in &mut flooders {
            flooder.challenge(*peer, node.mailbox).await;
        }
    }

    let get = signed_get(reader_peer, node.mailbox, &readers_nonce, &node.owner_key);
    assert_eq!(reader.request(reader_peer, get).await.unwrap(), the_blob());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_challenge_issued_to_one_peer_cannot_be_used_by_another_for_a_get() {
    let node = serve(&[]).await;
    let mut owner = TestClient::new();
    let owner_peer = owner.connect(&node.addr).await;
    let mut thief = TestClient::new();
    let thief_peer = thief.connect(&node.addr).await;

    let nonce = owner.challenge(owner_peer, node.mailbox).await;
    // The thief has the nonce and a perfect proof, but is another peer.
    let get = signed_get(thief_peer, node.mailbox, &nonce, &node.owner_key);
    assert_eq!(
        thief.request(thief_peer, get.clone()).await.unwrap(),
        Response::Error(ErrorCode::Denied)
    );
    // The refusal did not spend it: the owner still reads with the same nonce.
    assert_eq!(owner.request(owner_peer, get).await.unwrap(), the_blob());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_challenge_is_issued_for_an_unknown_mailbox_but_never_opens_it() {
    let node = serve(&[]).await;
    let mut client = TestClient::new();
    let peer = client.connect(&node.addr).await;
    let unknown = random_mailbox();
    // Writing is allowed to any mailbox (PS-015); reading needs a registered key.
    let put = Request::Put(Put {
        mailbox_id: unknown,
        blob: vec![1; 10],
        replica: false,
    });
    assert_eq!(client.request(peer, put).await.unwrap(), Response::Put);
    assert_eq!(
        client.read_mailbox(peer, unknown, &node.owner_key).await,
        Response::Error(ErrorCode::Denied)
    );
}
