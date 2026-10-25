// SPDX-License-Identifier: AGPL-3.0-only
//! The `pigeon-node` binary serving `/pigeon/mailbox/1` (PS-527): the flags and
//! the wiring in `main`, the `SQLite` registry on disk, and a restart.
//!
//! The rules are unit tests; `tests/mailbox_v1.rs` runs them over the network
//! with a hand-moved clock. Here the real clock, the real data directory and
//! the real process meet: a mailbox registered with one process is read by the
//! next one, and a registration removed from the file leaves the tombstone that
//! the owner rotates past.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111): a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{
    NodeProcess, TestClient,
    mailbox_owner::{Owner, register_request},
    unix_ms,
};
use pigeon_node::{
    registry::MailboxRegistry as _,
    store::{MailboxStore as _, SqliteMailboxStore, StoreLimits},
};
use pigeon_proto::{
    mailbox::{ErrorCode as ErrorCodeV0, Put, Request as RequestV0, Response as ResponseV0},
    mailbox_v1::{ErrorCode, Request as RequestV1, Response},
};

const BLOB: [u8; 12] = [0x3C; 12];
const LIMITS: StoreLimits = StoreLimits {
    max_total_bytes: 1 << 20,
    max_blobs_per_mailbox: 100,
};
const DB_FILE: &str = "mailboxes.db";

fn denied() -> Response {
    Response::Error(ErrorCode::Denied)
}

#[tokio::test(flavor = "multi_thread")]
async fn the_node_binary_is_closed_to_new_mailboxes_by_default() {
    let dir = tempfile::tempdir().unwrap();
    let node = NodeProcess::spawn(dir.path(), &["--listen", "/ip4/127.0.0.1/tcp/0"]);
    let addr = node.listen_addr("/tcp/");
    let mut client = TestClient::new();
    let peer = client.connect(&addr).await;
    assert_eq!(
        client
            .request_v1(peer, register_request(&Owner::new().record(1)))
            .await
            .unwrap(),
        Response::Error(ErrorCode::RegistrationClosed)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_node_binary_registers_mailboxes_up_to_its_quota() {
    let dir = tempfile::tempdir().unwrap();
    let node = NodeProcess::spawn(
        dir.path(),
        &[
            "--listen",
            "/ip4/127.0.0.1/tcp/0",
            "--allow-new-mailboxes",
            "--max-mailboxes",
            "1",
        ],
    );
    let addr = node.listen_addr("/tcp/");
    let mut client = TestClient::new();
    let peer = client.connect(&addr).await;
    let (first, second) = (Owner::new(), Owner::new());

    assert_eq!(
        client
            .request_v1(peer, register_request(&first.record(1)))
            .await
            .unwrap(),
        Response::Register
    );
    assert_eq!(
        client.read_v1(peer, &first).await,
        Response::Get { blobs: vec![] }
    );
    assert_eq!(
        client
            .request_v1(peer, register_request(&second.record(1)))
            .await
            .unwrap(),
        Response::Error(ErrorCode::QuotaExceeded)
    );
    // The owner of the held mailbox rotates inside the quota.
    assert_eq!(
        client
            .request_v1(peer, register_request(&first.record(2)))
            .await
            .unwrap(),
        Response::Register
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_registration_and_its_blobs_survive_a_restart_and_a_tombstone_is_rotated_past() {
    let dir = tempfile::tempdir().unwrap();
    let args = [
        "--listen",
        "/ip4/127.0.0.1/tcp/0",
        "--allow-new-mailboxes",
        "--max-mailboxes",
        "4",
    ];
    let owner = Owner::new();
    let original = owner.record(1);

    // First run: register over `/1` and stop the process. The blob goes into
    // the database file between the runs.
    let mut node = NodeProcess::spawn(dir.path(), &args);
    let addr = node.listen_addr("/tcp/");
    let mut client = TestClient::new();
    let peer = client.connect(&addr).await;
    assert_eq!(
        client
            .request_v1(peer, register_request(&original))
            .await
            .unwrap(),
        Response::Register
    );
    let _ = node.stop_and_collect_output();
    {
        let store = SqliteMailboxStore::open(&dir.path().join(DB_FILE), LIMITS).unwrap();
        owner.seed(&store, &BLOB);
    }

    // Second run, same data directory: the registration and the blob are
    // there, and the same record is a repeat.
    let mut node = NodeProcess::spawn(dir.path(), &args);
    let addr = node.listen_addr("/tcp/");
    let mut client = TestClient::new();
    let peer = client.connect(&addr).await;
    assert_eq!(
        client.read_v1(peer, &owner).await,
        Response::Get {
            blobs: vec![BLOB.to_vec()]
        }
    );
    assert_eq!(
        client
            .request_v1(peer, register_request(&original))
            .await
            .unwrap(),
        Response::Register
    );
    let _ = node.stop_and_collect_output();

    // The registration is removed from the file (garbage collection is O3's):
    // only the tombstone stays.
    {
        let store = SqliteMailboxStore::open(&dir.path().join(DB_FILE), LIMITS).unwrap();
        assert!(store.remove(&owner.id()).unwrap());
    }

    // Third run: the removed record is refused with the one answer, the
    // mailbox reads as unknown, and version + 1 registers it again.
    let mut node = NodeProcess::spawn(dir.path(), &args);
    let addr = node.listen_addr("/tcp/");
    let mut client = TestClient::new();
    let peer = client.connect(&addr).await;
    assert_eq!(
        client
            .request_v1(peer, register_request(&original))
            .await
            .unwrap(),
        denied()
    );
    assert_eq!(client.read_v1(peer, &owner).await, denied());
    assert_eq!(
        client
            .request_v1(peer, register_request(&owner.record(2)))
            .await
            .unwrap(),
        Response::Register
    );
    assert_eq!(
        client.read_v1(peer, &owner).await,
        Response::Get {
            blobs: vec![BLOB.to_vec()]
        }
    );
    let _ = node.stop_and_collect_output();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_signed_put_to_the_node_binary_is_stored_within_its_window_and_survives_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let args = [
        "--listen",
        "/ip4/127.0.0.1/tcp/0",
        "--allow-new-mailboxes",
        "--max-mailboxes",
        "4",
        "--put-replay-window-secs",
        "60",
    ];
    let owner = Owner::new();

    let mut node = NodeProcess::spawn(dir.path(), &args);
    let addr = node.listen_addr("/tcp/");
    let mut client = TestClient::new();
    let peer = client.connect(&addr).await;
    assert_eq!(
        client
            .request_v1(peer, register_request(&owner.record(1)))
            .await
            .unwrap(),
        Response::Register
    );
    // The window is the one the flag sets: 120 s old is refused, 30 s old is not.
    let stale = owner.put(b"too old for a 60 s window", unix_ms() - 120_000);
    assert!(matches!(
        client
            .request_v1(peer, RequestV1::Put(stale))
            .await
            .unwrap(),
        Response::TimestampRefused { .. }
    ));
    let recent = owner.put(&BLOB, unix_ms() - 30_000);
    assert_eq!(
        client
            .request_v1(peer, RequestV1::Put(recent))
            .await
            .unwrap(),
        Response::Put
    );
    let _ = node.stop_and_collect_output();

    // Second run: the blob, stored with its proof, is read with a signed `Get`.
    let mut node = NodeProcess::spawn(dir.path(), &args);
    let addr = node.listen_addr("/tcp/");
    let mut client = TestClient::new();
    let peer = client.connect(&addr).await;
    assert_eq!(
        client.read_v1(peer, &owner).await,
        Response::Get {
            blobs: vec![BLOB.to_vec()]
        }
    );
    let _ = node.stop_and_collect_output();
}

#[tokio::test(flavor = "multi_thread")]
async fn the_node_binary_denies_a_get_for_a_mailbox_nobody_registered() {
    let dir = tempfile::tempdir().unwrap();
    let owner = Owner::new();
    // A blob under an id nobody registered is not readable by anyone, not even
    // by the key the id would come from.
    {
        let store = SqliteMailboxStore::open(&dir.path().join(DB_FILE), LIMITS).unwrap();
        owner.seed(&store, &BLOB);
    }
    let node = NodeProcess::spawn(dir.path(), &["--listen", "/ip4/127.0.0.1/tcp/0"]);
    let addr = node.listen_addr("/tcp/");
    let mut client = TestClient::new();
    let peer = client.connect(&addr).await;
    assert_eq!(client.read_v1(peer, &owner).await, denied());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_v0_put_to_the_node_binary_is_denied_and_the_blob_is_not_read_on_v1() {
    let dir = tempfile::tempdir().unwrap();
    let mut node = NodeProcess::spawn(
        dir.path(),
        &[
            "--listen",
            "/ip4/127.0.0.1/tcp/0",
            "--allow-new-mailboxes",
            "--max-mailboxes",
            "1",
        ],
    );
    let addr = node.listen_addr("/tcp/");
    let mut client = TestClient::new();
    let peer = client.connect(&addr).await;
    let owner = Owner::new();
    assert_eq!(
        client
            .request_v1(peer, register_request(&owner.record(1)))
            .await
            .unwrap(),
        Response::Register
    );
    // Anyone who knows the mailbox id can send this: it carries no write proof.
    for replica in [false, true] {
        let put = RequestV0::Put(Put {
            mailbox_id: owner.id(),
            blob: BLOB.to_vec(),
            replica,
        });
        assert_eq!(
            client.request(peer, put).await.unwrap(),
            ResponseV0::Error(ErrorCodeV0::Denied)
        );
    }
    assert_eq!(
        client.read_v1(peer, &owner).await,
        Response::Get { blobs: vec![] }
    );
    let _ = node.stop_and_collect_output();
    // Nothing reached the file either.
    let store = SqliteMailboxStore::open(&dir.path().join(DB_FILE), LIMITS).unwrap();
    assert_eq!(store.blob_count(&owner.id()).unwrap(), 0);
}
