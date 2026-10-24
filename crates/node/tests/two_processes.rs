// SPDX-License-Identifier: AGPL-3.0-only
//! Acceptance criteria 2 and 3 of PS-015, with real processes.
//!
//! Two `pigeon-node` processes with separate data directories (no shared
//! volume) run on different ports. A client writes to node A; A replicates the
//! blob to node B over `/pigeon/mailbox/0`. The test then reads the blob from
//! B's own `SQLite` file with the `MailboxStore` API.
//!
//! Over the network the binary serves no `Get` on `/pigeon/mailbox/0` any more
//! (PS-498): its device-key registry was dropped, and the read under the
//! mailbox key comes with `/pigeon/mailbox/1`. The test shows that a `Get`
//! for a blob that is on B's disk is denied by both processes.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111): a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::time::{Duration, Instant};

use common::{NodeProcess, TestClient, WAIT, peer_of, random_mailbox};
use pigeon_node::store::{MailboxStore, SqliteMailboxStore, StoreLimits};
use pigeon_proto::{
    challenge::{ChallengeNonce, ChallengeRequest},
    mailbox::{ErrorCode, Get, Put, Request, Response},
};

const LIMITS: StoreLimits = StoreLimits {
    max_total_bytes: 1 << 30,
    max_blobs_per_mailbox: 10_000,
};

async fn eventually<T>(mut probe: impl FnMut() -> Option<T>) -> T {
    let deadline = Instant::now() + WAIT;
    loop {
        if let Some(found) = probe() {
            return found;
        }
        assert!(Instant::now() < deadline, "condition not reached in time");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn blob_written_to_node_a_arrives_at_node_b_and_no_get_is_served_by_either_node() {
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();

    // Node B listens; node A joins it and replicates what it accepts.
    let node_b = NodeProcess::spawn(dir_b.path(), &["--listen", "/ip4/127.0.0.1/tcp/0"]);
    let addr_b = node_b.listen_addr("/tcp/");
    let node_a = NodeProcess::spawn(
        dir_a.path(),
        &[
            "--listen",
            "/ip4/127.0.0.1/tcp/0",
            "--listen",
            "/ip4/127.0.0.1/udp/0/quic-v1",
            "--peer",
            &addr_b.to_string(),
            "--replicate",
        ],
    );
    let addr_a = node_a.listen_addr("/tcp/");
    let addr_a_quic = node_a.listen_addr("/quic-v1");
    assert_ne!(addr_a, addr_b);
    node_a.wait_log(&["connected", &peer_of(&addr_b).to_string()]);

    // A client with a random 256-bit mailbox writes to A over QUIC.
    let mailbox = random_mailbox();
    let blob = vec![0xC3; 4096];
    let mut client = TestClient::new();
    let peer_a = client.connect(&addr_a_quic).await;
    let put = Request::Put(Put {
        mailbox_id: mailbox,
        blob: blob.clone(),
        replica: false,
    });
    assert_eq!(client.request(peer_a, put).await.unwrap(), Response::Put);

    // The blob is in A's file...
    let store_a = SqliteMailboxStore::open(&dir_a.path().join("mailboxes.db"), LIMITS).unwrap();
    assert_eq!(
        store_a.get(&mailbox, 10, 1 << 20).unwrap(),
        vec![blob.clone()]
    );
    // ...and it reaches B's own file, written by the B process.
    let store_b = SqliteMailboxStore::open(&dir_b.path().join("mailboxes.db"), LIMITS).unwrap();
    let on_b = eventually(|| {
        let blobs = store_b.get(&mailbox, 10, 1 << 20).unwrap();
        (!blobs.is_empty()).then_some(blobs)
    })
    .await;
    assert_eq!(on_b, vec![blob]);
    // B did not forward the replica back (it has no peers; A holds exactly one copy).
    assert_eq!(store_a.blob_count(&mailbox).unwrap(), 1);
    assert_eq!(store_b.blob_count(&mailbox).unwrap(), 1);

    // The blob is on B's disk, yet no `Get` is served: not with a proof of any
    // kind, and not for the node that took the write either.
    let denied = Response::Error(ErrorCode::Denied);
    let peer_b = client.connect(&addr_b).await;
    for (node, proof) in [
        (peer_b, vec![]),
        (peer_b, vec![0x5A; 64]),
        (peer_a, vec![0x5A; 64]),
    ] {
        let get = Request::Get(Get {
            mailbox_id: mailbox,
            auth_proof: proof,
            challenge_nonce: ChallengeNonce::new([0x42; 32]),
        });
        assert_eq!(client.request(node, get).await.unwrap(), denied);
    }
    // A challenge is not issued either: there is nothing left to answer it.
    let challenge = Request::Challenge(ChallengeRequest {
        mailbox_id: mailbox,
    });
    assert_eq!(client.request(peer_b, challenge).await.unwrap(), denied);
}
