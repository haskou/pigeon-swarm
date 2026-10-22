// SPDX-License-Identifier: AGPL-3.0-only
//! Acceptance criteria 2 and 3 of PS-015 and criterion 3 of PS-082, with real
//! processes.
//!
//! Two `pigeon-node` processes with separate data directories (no shared
//! volume) run on different ports. A client writes to node A; A replicates the
//! blob to node B over `/pigeon/mailbox/0`. The test then reads the blob from
//! B's own `SQLite` file with the `MailboxStore` API.
//!
//! Reading goes through the real `MailboxAuth` of the binary
//! (`SignedChallengeAuth`): the test registers a device authentication key for
//! the mailbox in B's database, asks B for a challenge, signs it with that key
//! and gets the blob from B over the network. Every other way to read is
//! denied: a reused challenge, another key, an unregistered mailbox (node A),
//! no signature at all.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111): a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::time::{Duration, Instant};

use common::{NodeProcess, TestClient, WAIT, peer_of, random_mailbox, signed_get};
use pigeon_crypto::device_auth::DeviceAuthKey;
use pigeon_node::{
    registry::{MailboxRegistry as _, RegisterOutcome},
    store::{MailboxStore, SqliteMailboxStore, StoreLimits},
};
use pigeon_proto::{
    challenge::ChallengeNonce,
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
async fn blob_written_to_node_a_arrives_at_node_b_and_is_read_there_with_a_signed_get() {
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

    // The mailbox owner's device authentication key is registered with node B
    // only: B's database is the registry its `MailboxAuth` reads at every Get.
    let owner_key = DeviceAuthKey::generate().unwrap();
    assert_eq!(
        store_b
            .register(&mailbox, &owner_key.public_key().unwrap())
            .unwrap(),
        RegisterOutcome::Registered
    );

    // PS-082 criterion 3: a real, authorized Get over the network.
    let peer_b = client.connect(&addr_b).await;
    assert_eq!(
        client.read_mailbox(peer_b, mailbox, &owner_key).await,
        Response::Get {
            blobs: vec![vec![0xC3; 4096]]
        }
    );
    // Reading is non-destructive, and every read needs its own challenge.
    assert_eq!(
        client.read_mailbox(peer_b, mailbox, &owner_key).await,
        Response::Get {
            blobs: vec![vec![0xC3; 4096]]
        }
    );

    let denied = Response::Error(ErrorCode::Denied);
    // A challenge that was already used is denied, signature and all.
    let nonce = client.challenge(peer_b, mailbox).await;
    let get = signed_get(peer_b, mailbox, &nonce, &owner_key);
    assert!(matches!(
        client.request(peer_b, get.clone()).await.unwrap(),
        Response::Get { .. }
    ));
    assert_eq!(client.request(peer_b, get).await.unwrap(), denied);

    // Another key, or no signature, is denied.
    let stranger = DeviceAuthKey::generate().unwrap();
    assert_eq!(
        client.read_mailbox(peer_b, mailbox, &stranger).await,
        denied
    );
    let nonce = client.challenge(peer_b, mailbox).await;
    let unsigned = Request::Get(Get {
        mailbox_id: mailbox,
        auth_proof: vec![],
        challenge_nonce: nonce,
    });
    assert_eq!(client.request(peer_b, unsigned).await.unwrap(), denied);
    // A challenge nobody issued is denied.
    let invented = ChallengeNonce::new([0x42; 32]);
    let get = signed_get(peer_b, mailbox, &invented, &owner_key);
    assert_eq!(client.request(peer_b, get).await.unwrap(), denied);

    // An unregistered mailbox is denied exactly like a bad proof, on B...
    let unregistered = random_mailbox();
    assert_eq!(
        client.read_mailbox(peer_b, unregistered, &owner_key).await,
        denied
    );
    // ...and node A, where the key was never registered, denies the owner too.
    assert_eq!(
        client.read_mailbox(peer_a, mailbox, &owner_key).await,
        denied
    );
}
