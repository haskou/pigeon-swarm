// SPDX-License-Identifier: AGPL-3.0-only
//! Two `pigeon-node` processes with separate data directories (no shared
//! volume) on different ports, node A listing node B as a peer (PS-015, PS-527,
//! PS-497: the node forwards nothing to its peers).
//!
//! Over the network the binary accepts no `Put` and serves no `Get` on
//! `/pigeon/mailbox/0` (PS-498, PS-527; ADR 0021 section 2.12): a `/0` `Put`
//! carries no write proof and `/1` serves the same store, and the device-key
//! registry that a `/0` `Get` needed was dropped. The test shows that a `Put`
//! to A, and a replica `Put` to B, are denied and reach no file, and that a
//! `Get` for a blob that is on a disk is denied by both processes.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111): a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::time::Duration;

use common::{NodeProcess, TestClient, mailbox_owner::seed_blob, peer_of, random_mailbox};
use pigeon_node::store::{MailboxStore, SqliteMailboxStore, StoreLimits};
use pigeon_proto::{
    challenge::{ChallengeNonce, ChallengeRequest},
    mailbox::{ErrorCode, Get, Put, Request, Response},
};

const LIMITS: StoreLimits = StoreLimits {
    max_total_bytes: 1 << 30,
    max_blobs_per_mailbox: 10_000,
};

#[tokio::test(flavor = "multi_thread")]
async fn a_v0_put_is_denied_by_both_nodes_and_no_get_is_served_by_either() {
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    // A blob that is on each disk before the nodes start: it is the only way
    // to have one, since neither node accepts a `Put`.
    let held = random_mailbox();
    let held_blob = vec![0xC3; 4096];
    for dir in [&dir_a, &dir_b] {
        let store = SqliteMailboxStore::open(&dir.path().join("mailboxes.db"), LIMITS).unwrap();
        seed_blob(&store, &held, &held_blob);
    }

    // Node B listens; node A joins it. Neither accepts a `/0` `Put`, so there
    // is nothing to forward.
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
        ],
    );
    let addr_a = node_a.listen_addr("/tcp/");
    let addr_a_quic = node_a.listen_addr("/quic-v1");
    assert_ne!(addr_a, addr_b);
    node_a.wait_log(&["connected", &peer_of(&addr_b).to_string()]);

    // A client with a random 256-bit mailbox writes to A over QUIC, and sends
    // B a replica: both are denied.
    let mailbox = random_mailbox();
    let denied = Response::Error(ErrorCode::Denied);
    let mut client = TestClient::new();
    let peer_a = client.connect(&addr_a_quic).await;
    let peer_b = client.connect(&addr_b).await;
    for (node, replica) in [(peer_a, false), (peer_b, true)] {
        let put = Request::Put(Put {
            mailbox_id: mailbox,
            blob: vec![0x5C; 4096],
            replica,
        });
        assert_eq!(client.request(node, put).await.unwrap(), denied);
    }

    // Nothing was stored, and no replica reached B in a time that is many
    // times what one needed when `/0` `Put` was still accepted.
    tokio::time::sleep(Duration::from_secs(2)).await;
    let store_a = SqliteMailboxStore::open(&dir_a.path().join("mailboxes.db"), LIMITS).unwrap();
    let store_b = SqliteMailboxStore::open(&dir_b.path().join("mailboxes.db"), LIMITS).unwrap();
    for store in [&store_a, &store_b] {
        assert_eq!(store.blob_count(&mailbox).unwrap(), 0);
        assert_eq!(
            store.get(&held, 10, 1 << 20).unwrap(),
            vec![held_blob.clone()]
        );
    }

    // The blob is on both disks, yet no `Get` is served: not with a proof of
    // any kind, and not by the node that "took the write" either.
    for (node, proof) in [
        (peer_b, vec![]),
        (peer_b, vec![0x5A; 64]),
        (peer_a, vec![0x5A; 64]),
    ] {
        let get = Request::Get(Get {
            mailbox_id: held,
            auth_proof: proof,
            challenge_nonce: ChallengeNonce::new([0x42; 32]),
        });
        assert_eq!(client.request(node, get).await.unwrap(), denied);
    }
    // A challenge is not issued either: there is nothing left to answer it.
    let challenge = Request::Challenge(ChallengeRequest { mailbox_id: held });
    assert_eq!(client.request(peer_b, challenge).await.unwrap(), denied);
}
