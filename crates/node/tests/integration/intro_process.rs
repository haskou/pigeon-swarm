// SPDX-License-Identifier: AGPL-3.0-only
//! The `pigeon-node` binary serving the intro queues (PS-515): the flags and the
//! wiring in `main`, the intro database on disk, and a restart.
//!
//! The rules are `tests/integration/intro_node.rs` and `tests/integration/intro_wire.rs`, with a clock
//! moved by hand. Here the real clock, the real data directory and the real
//! process meet: a first message left with one process is read from the file by
//! the next one.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111): a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::common;
use pigeon_platform::data_dir::private_tempdir;

use common::{
    NodeProcess, TestClient,
    intro_node::{
        INTRO_BLOB_BYTES, node_flags, put_request, read_challenge_request, read_request,
        reserve_request,
    },
    peer_of,
    records::{Account, Device, SERVED_NETWORK},
};
use libp2p::{Multiaddr, PeerId};
use pigeon_net::directory::{DirectoryRequest, DirectoryResponse, RecordKind};
use pigeon_node::intro::blob_name::intro_blob_name;
use pigeon_proto::mailbox_v1::Response;

fn spawn(dir: &std::path::Path) -> NodeProcess {
    let flags = node_flags();
    let flags: Vec<&str> = flags.iter().map(String::as_str).collect();
    NodeProcess::spawn(dir, &flags)
}

/// Publishes the account of `device` to the node at `addr`, prekeys included.
async fn make_custodian(
    client: &mut TestClient,
    addr: &Multiaddr,
    account: &Account,
    device: &Device,
) {
    let node = client.connect(addr).await;
    let requests = [
        DirectoryRequest::PublishRecord {
            kind: RecordKind::IdentityDoc,
            record: account.doc(1, &[SERVED_NETWORK]),
        },
        DirectoryRequest::PublishRecord {
            kind: RecordKind::DeviceList,
            record: account.list_of(1, &[device]),
        },
        DirectoryRequest::PublishBundle(Box::new(account.bundle(device, 1))),
        DirectoryRequest::PublishPrekeys(Box::new(account.batch(&node, device, 1, 5))),
    ];
    for request in requests {
        let answer = client
            .directory_request(node, request.clone())
            .await
            .unwrap();
        assert!(
            !matches!(answer, DirectoryResponse::Error { .. }),
            "{request:?}: {answer:?}"
        );
    }
}

async fn read_blobs(
    client: &mut TestClient,
    node: PeerId,
    account: &Account,
    device: &Device,
) -> Response {
    let nonce = match client
        .request_v1(node, read_challenge_request(account, device))
        .await
        .unwrap()
    {
        Response::Challenge { nonce } => nonce,
        other => panic!("no challenge: {other:?}"),
    };
    let node = client.authenticated_peer(node);
    let proof = account.intro_read_proof(device, device.id, &node, &nonce);
    client
        .request_v1(node, read_request(account, device.id, proof, nonce))
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_first_message_left_with_one_process_is_read_from_the_file_by_the_next() {
    let dir = private_tempdir().unwrap();
    let (account, device) = (Account::alice(), Device::new(1));

    let mut node = spawn(dir.path());
    let addr = node.listen_addr("/tcp/");
    let mut stranger = TestClient::new();
    make_custodian(&mut stranger, &addr, &account, &device).await;
    let node_peer = peer_of(&addr);
    let ticket = match stranger
        .request_v1(node_peer, reserve_request(&account, 1))
        .await
        .unwrap()
    {
        Response::ReserveIntro { ticket } => ticket,
        other => panic!("no ticket: {other:?}"),
    };
    assert_eq!(
        stranger
            .request_v1(node_peer, put_request(&account, 1, ticket, 0x5A))
            .await
            .unwrap(),
        Response::PutIntro
    );
    assert!(node.stop_gracefully().success());
    assert!(dir.path().join("intro.db").is_file());

    // A new process on the same directory has a new identity; the proof is
    // bound to it.
    let node = spawn(dir.path());
    let addr = node.listen_addr("/tcp/");
    let mut owner = TestClient::new();
    let node_peer = owner.connect(&addr).await;
    assert_eq!(
        read_blobs(&mut owner, node_peer, &account, &device).await,
        Response::ReadIntro {
            blobs: vec![vec![0x5A; INTRO_BLOB_BYTES]],
            names: vec![intro_blob_name(&[0x5A; INTRO_BLOB_BYTES])],
        }
    );
    drop(node);
}
