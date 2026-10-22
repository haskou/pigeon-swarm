// SPDX-License-Identifier: AGPL-3.0-only
//! `Register` behind a real in-process node, over libp2p, with real `XEdDSA`
//! keys: a mailbox is registered with a proof of possession and can then be
//! read with a signed `Get`; bad proofs, admission off, the quota and a second
//! key for the same mailbox are refused. One test runs the `pigeon-node`
//! binary to cover the command-line flags and the wiring in `main`.
//!
//! The rules themselves are unit tests in `challenge_auth/register_tests.rs`.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111): a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::Arc;

use clap::Parser as _;
use common::{NodeProcess, TestClient, WAIT, random_mailbox, signed_get, signed_register};
use libp2p::{Multiaddr, PeerId};
use pigeon_crypto::device_auth::DeviceAuthKey;
use pigeon_node::{
    challenge_auth::SignedChallengeAuth,
    config::Config,
    node::{Node, NodeEvent},
    registry::{MailboxRegistry, MemoryMailboxRegistry},
    store::MemoryMailboxStore,
};
use pigeon_platform::clock::ManualClock;
use pigeon_proto::{
    challenge::register_proof_message,
    mailbox::{ErrorCode, MailboxId, Put, Register, Request, Response},
};
use tokio::sync::{mpsc, oneshot};

const BLOB: [u8; 10] = [9; 10];

struct Served {
    addr: Multiaddr,
    registry: Arc<MemoryMailboxRegistry>,
    _stop: oneshot::Sender<()>,
}

/// A running node on an empty registry; `extra_args` are node flags.
async fn serve(extra_args: &[&str]) -> Served {
    let mut args = vec!["pigeon-node", "--listen", "/ip4/127.0.0.1/tcp/0"];
    args.extend_from_slice(extra_args);
    let config = Config::try_parse_from(args).unwrap();
    config.validate().unwrap();

    let store = Arc::new(MemoryMailboxStore::new(config.store_limits()));
    let registry = Arc::new(MemoryMailboxRegistry::new());
    let clock = Arc::new(ManualClock::at_unix_secs(1_800_000_000));
    let auth = SignedChallengeAuth::new(registry.clone(), clock, config.challenge_limits())
        .unwrap()
        .with_admission(config.admission_policy());
    let node = Node::new(&config, store.clone(), Arc::new(auth)).unwrap();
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
        registry,
        _stop: stop,
    }
}

const OPEN: &[&str] = &["--allow-new-mailboxes", "--max-mailboxes", "2"];

fn denied() -> Response {
    Response::Error(ErrorCode::Denied)
}

fn put_blob(mailbox: MailboxId) -> Request {
    Request::Put(Put {
        mailbox_id: mailbox,
        blob: BLOB.to_vec(),
        replica: false,
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn a_registered_mailbox_can_be_read_with_a_signed_get() {
    let node = serve(OPEN).await;
    let mut client = TestClient::new();
    let peer = client.connect(&node.addr).await;
    let (mailbox, key) = (random_mailbox(), DeviceAuthKey::generate().unwrap());

    assert_eq!(
        client.register_mailbox(peer, mailbox, &key).await,
        Response::Register
    );
    assert_eq!(
        node.registry.read_key(&mailbox).unwrap(),
        Some(key.public_key().unwrap())
    );
    assert_eq!(
        client.request(peer, put_blob(mailbox)).await.unwrap(),
        Response::Put
    );
    assert_eq!(
        client.read_mailbox(peer, mailbox, &key).await,
        Response::Get {
            blobs: vec![BLOB.to_vec()]
        }
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_challenge_issued_to_one_peer_cannot_be_used_by_another_to_register() {
    let node = serve(OPEN).await;
    let mut owner = TestClient::new();
    let owner_peer = owner.connect(&node.addr).await;
    let mut thief = TestClient::new();
    let thief_peer = thief.connect(&node.addr).await;
    let (mailbox, key) = (random_mailbox(), DeviceAuthKey::generate().unwrap());

    let nonce = owner.challenge(owner_peer, mailbox).await;
    let register = signed_register(owner_peer, mailbox, &nonce, &key);
    assert_eq!(
        thief.request(thief_peer, register.clone()).await.unwrap(),
        denied()
    );
    assert_eq!(node.registry.read_key(&mailbox).unwrap(), None);
    // The refusal did not spend it: the owner registers with the same nonce.
    assert_eq!(
        owner.request(owner_peer, register).await.unwrap(),
        Response::Register
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn registering_the_same_mailbox_and_key_again_succeeds() {
    let node = serve(OPEN).await;
    let mut client = TestClient::new();
    let peer = client.connect(&node.addr).await;
    let (mailbox, key) = (random_mailbox(), DeviceAuthKey::generate().unwrap());
    for _ in 0..2 {
        assert_eq!(
            client.register_mailbox(peer, mailbox, &key).await,
            Response::Register
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_second_key_for_a_registered_mailbox_is_a_conflict_and_changes_nothing() {
    let node = serve(OPEN).await;
    let mut client = TestClient::new();
    let peer = client.connect(&node.addr).await;
    let mailbox = random_mailbox();
    let (owner, intruder) = (
        DeviceAuthKey::generate().unwrap(),
        DeviceAuthKey::generate().unwrap(),
    );
    assert_eq!(
        client.register_mailbox(peer, mailbox, &owner).await,
        Response::Register
    );
    assert_eq!(
        client.register_mailbox(peer, mailbox, &intruder).await,
        Response::Error(ErrorCode::KeyConflict)
    );
    // The owner still reads; the intruder does not.
    assert!(matches!(
        client.read_mailbox(peer, mailbox, &owner).await,
        Response::Get { .. }
    ));
    assert_eq!(
        client.read_mailbox(peer, mailbox, &intruder).await,
        denied()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_proof_signed_by_another_key_than_the_registered_one_is_denied() {
    let node = serve(OPEN).await;
    let mut client = TestClient::new();
    let peer = client.connect(&node.addr).await;
    let mailbox = random_mailbox();
    let (claimed, signer) = (
        DeviceAuthKey::generate().unwrap(),
        DeviceAuthKey::generate().unwrap(),
    );
    // A request that names `claimed` but is signed by `signer`.
    let nonce = client.challenge(peer, mailbox).await;
    let Request::Register(honest) = signed_register(peer, mailbox, &nonce, &signer) else {
        unreachable!("signed_register builds a Register");
    };
    let forged = Request::Register(Register {
        public_key: claimed.public_key().unwrap().serialize(),
        ..honest
    });
    assert_eq!(client.request(peer, forged).await.unwrap(), denied());
    assert_eq!(node.registry.read_key(&mailbox).unwrap(), None);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_proof_built_for_another_nodes_peer_id_is_denied() {
    let node = serve(OPEN).await;
    let mut client = TestClient::new();
    let peer = client.connect(&node.addr).await;
    let (mailbox, key) = (random_mailbox(), DeviceAuthKey::generate().unwrap());
    let nonce = client.challenge(peer, mailbox).await;
    // The registrant signed for a node it did not connect to.
    let other_node = PeerId::random();
    assert_ne!(other_node, peer);
    let request = signed_register(other_node, mailbox, &nonce, &key);
    assert_eq!(client.request(peer, request).await.unwrap(), denied());
    assert_eq!(node.registry.read_key(&mailbox).unwrap(), None);
    // The same key with the authenticated peer id is accepted.
    assert_eq!(
        client.register_mailbox(peer, mailbox, &key).await,
        Response::Register
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_test_client_signs_only_for_a_peer_its_connection_authenticated() {
    let node = serve(OPEN).await;
    let mut client = TestClient::new();
    let peer = client.connect(&node.addr).await;
    assert_eq!(client.authenticated_peer(peer), peer);
    let stranger = PeerId::random();
    let attempt = std::panic::AssertUnwindSafe(|| client.authenticated_peer(stranger));
    assert!(std::panic::catch_unwind(attempt).is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_get_proof_is_not_accepted_as_a_register_proof() {
    let node = serve(OPEN).await;
    let mut client = TestClient::new();
    let peer = client.connect(&node.addr).await;
    let (mailbox, key) = (random_mailbox(), DeviceAuthKey::generate().unwrap());
    let nonce = client.challenge(peer, mailbox).await;
    let Request::Get(get) = signed_get(peer, mailbox, &nonce, &key) else {
        unreachable!("signed_get builds a Get");
    };
    let request = Request::Register(Register {
        mailbox_id: mailbox,
        public_key: key.public_key().unwrap().serialize(),
        proof: get.auth_proof,
        challenge_nonce: nonce,
    });
    assert_eq!(client.request(peer, request).await.unwrap(), denied());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_register_without_a_challenge_from_the_node_is_denied() {
    let node = serve(OPEN).await;
    let mut client = TestClient::new();
    let peer = client.connect(&node.addr).await;
    let (mailbox, key) = (random_mailbox(), DeviceAuthKey::generate().unwrap());
    let invented = pigeon_proto::challenge::ChallengeNonce::new([0x42; 32]);
    let public_key = key.public_key().unwrap().serialize();
    let message =
        register_proof_message(&peer.to_bytes(), &mailbox, &public_key, &invented).unwrap();
    let request = Request::Register(Register {
        mailbox_id: mailbox,
        public_key,
        proof: key.sign(&message).unwrap().as_bytes().to_vec(),
        challenge_nonce: invented,
    });
    assert_eq!(client.request(peer, request).await.unwrap(), denied());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_replayed_register_is_denied_even_though_the_mailbox_is_new() {
    let node = serve(OPEN).await;
    let mut client = TestClient::new();
    let peer = client.connect(&node.addr).await;
    let (mailbox, key) = (random_mailbox(), DeviceAuthKey::generate().unwrap());
    let nonce = client.challenge(peer, mailbox).await;
    let request = signed_register(peer, mailbox, &nonce, &key);
    assert_eq!(
        client.request(peer, request.clone()).await.unwrap(),
        Response::Register
    );
    assert_eq!(client.request(peer, request).await.unwrap(), denied());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_node_that_does_not_allow_new_mailboxes_registers_nobody() {
    let node = serve(&[]).await;
    let mut client = TestClient::new();
    let peer = client.connect(&node.addr).await;
    let (mailbox, key) = (random_mailbox(), DeviceAuthKey::generate().unwrap());
    assert_eq!(
        client.register_mailbox(peer, mailbox, &key).await,
        Response::Error(ErrorCode::RegistrationClosed)
    );
    assert_eq!(node.registry.read_key(&mailbox).unwrap(), None);
    assert_eq!(client.read_mailbox(peer, mailbox, &key).await, denied());
}

#[tokio::test(flavor = "multi_thread")]
async fn over_the_mailbox_quota_registration_is_an_explicit_error_and_nothing_is_evicted() {
    let node = serve(OPEN).await;
    let mut client = TestClient::new();
    let peer = client.connect(&node.addr).await;
    let registered: Vec<(MailboxId, DeviceAuthKey)> = (0..2)
        .map(|_| (random_mailbox(), DeviceAuthKey::generate().unwrap()))
        .collect();
    for (mailbox, key) in &registered {
        assert_eq!(
            client.register_mailbox(peer, *mailbox, key).await,
            Response::Register
        );
    }

    let (extra, extra_key) = (random_mailbox(), DeviceAuthKey::generate().unwrap());
    assert_eq!(
        client.register_mailbox(peer, extra, &extra_key).await,
        Response::Error(ErrorCode::QuotaExceeded)
    );
    assert_eq!(node.registry.read_key(&extra).unwrap(), None);
    for (mailbox, key) in &registered {
        assert!(matches!(
            client.read_mailbox(peer, *mailbox, key).await,
            Response::Get { .. }
        ));
    }
    // An owner can still register its own mailbox again at the limit.
    assert_eq!(
        client
            .register_mailbox(peer, registered[0].0, &registered[0].1)
            .await,
        Response::Register
    );
}

/// The binary: flags, wiring in `main` and the `SQLite` registry.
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
    let (first, first_key) = (random_mailbox(), DeviceAuthKey::generate().unwrap());
    let (second, second_key) = (random_mailbox(), DeviceAuthKey::generate().unwrap());

    assert_eq!(
        client.register_mailbox(peer, first, &first_key).await,
        Response::Register
    );
    assert_eq!(
        client.read_mailbox(peer, first, &first_key).await,
        Response::Get { blobs: vec![] }
    );
    assert_eq!(
        client.register_mailbox(peer, second, &second_key).await,
        Response::Error(ErrorCode::QuotaExceeded)
    );
    assert_eq!(
        client.register_mailbox(peer, first, &second_key).await,
        Response::Error(ErrorCode::KeyConflict)
    );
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
            .register_mailbox(peer, random_mailbox(), &DeviceAuthKey::generate().unwrap())
            .await,
        Response::Error(ErrorCode::RegistrationClosed)
    );
}
