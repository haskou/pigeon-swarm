// SPDX-License-Identifier: AGPL-3.0-only
//! `/pigeon/directory/0` end to end (ADR 0014): real `pigeon-node`
//! processes with their own data directories, real libp2p connections over
//! loopback, real signed records. A publisher node and a reader node are two
//! separate libp2p peers; what one publishes the other fetches.
//!
//! The rate bucket is shared with `/pigeon/mailbox/1`, which is tested on an
//! in-process node (the same code the binary runs, with a test-chosen rate).

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::common;
use pigeon_platform::data_dir::private_tempdir;

use std::{
    num::NonZeroUsize,
    sync::Arc,
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use clap::Parser as _;
use common::fixture::next_node_identity;
use common::records::{Account, Device, SERVED_NETWORK, SERVED_NETWORK_HEX};
use common::{NodeProcess, TestClient, WAIT, is_probe_answer, peer_of, probe_request};
use libp2p::{Multiaddr, PeerId};
use pigeon_crypto::clock::Clock;
use pigeon_crypto::identity_records::profile::VerifiedProfile;
use pigeon_crypto::signature_gate::VerificationGate;
use pigeon_node::directory::{NodeGate, PublishLimits};
use pigeon_node::{
    config::Config,
    directory::{DIRECTORY_DB_FILE, DirectoryStores},
    mailbox_v1,
    node::{Node, NodeEvent},
    records::handle_entry::HandleStoreSetup,
    store::SqliteMailboxStore,
};
use pigeon_platform::clock::SystemClock;
use pigeon_proto::directory::{DirectoryRequest, DirectoryResponse, ErrorCode, RecordKind};
use tokio::sync::{mpsc, oneshot};

const LISTEN_TCP: &str = "/ip4/127.0.0.1/tcp/0";

fn fetch(kind: RecordKind, account: &Account) -> DirectoryRequest {
    DirectoryRequest::FetchRecord {
        kind,
        account_id: account.account_id_bytes(),
    }
}

fn publish(kind: RecordKind, record: Vec<u8>) -> DirectoryRequest {
    DirectoryRequest::PublishRecord { kind, record }
}

fn record_of(response: DirectoryResponse) -> Vec<u8> {
    match response {
        DirectoryResponse::FetchRecord { record } => record,
        other => panic!("expected a record, got {other:?}"),
    }
}

/// A node process that takes new identities of the network the tests serve.
fn open_node(data_dir: &std::path::Path) -> NodeProcess {
    NodeProcess::spawn(
        data_dir,
        &[
            "--listen",
            LISTEN_TCP,
            "--allow-new-identities",
            "--max-identities",
            "10",
            "--served-network",
            SERVED_NETWORK_HEX,
        ],
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn what_one_node_publishes_another_node_fetches() {
    let data = private_tempdir().unwrap();
    let server = open_node(data.path());
    let addr = server.listen_addr("/tcp/");
    let server_peer = peer_of(&addr);

    let alice = Account::alice();
    let device = Device::new(1);
    let doc = alice.doc(1, &[SERVED_NETWORK]);
    let list = alice.list(1, &device);
    let profile = alice.profile(1, "Alice");
    let bundle = alice.bundle(&device, 1);

    // The publisher: a first identity, then what depends on it, in the order
    // ADR 0014 section 2.4 requires.
    let mut publisher = TestClient::new();
    let peer = publisher.connect(&addr).await;
    assert_eq!(peer, server_peer);
    let steps = [
        (
            publish(RecordKind::IdentityDoc, doc.clone()),
            DirectoryResponse::PublishRecord { version: 1 },
        ),
        (
            publish(RecordKind::DeviceList, list.clone()),
            DirectoryResponse::PublishRecord { version: 1 },
        ),
        (
            publish(RecordKind::Profile, profile.clone()),
            DirectoryResponse::PublishRecord { version: 1 },
        ),
        (
            DirectoryRequest::PublishBundle(Box::new(bundle.clone())),
            DirectoryResponse::PublishBundle { version: 1 },
        ),
        (
            DirectoryRequest::PublishPrekeys(Box::new(alice.batch(&peer, &device, 1, 20))),
            DirectoryResponse::PublishPrekeys {
                stored: 20,
                rejected: 0,
            },
        ),
    ];
    for (request, expected) in steps {
        let answer = publisher.directory_request(peer, request.clone()).await;
        assert_eq!(answer.unwrap(), expected, "{request:?}");
    }

    // The reader is another libp2p node with no state of the publisher.
    let mut reader = TestClient::new();
    let peer = reader.connect(&addr).await;
    for (kind, stored) in [
        (RecordKind::IdentityDoc, &doc),
        (RecordKind::DeviceList, &list),
        (RecordKind::Profile, &profile),
    ] {
        let answer = reader
            .directory_request(peer, fetch(kind, &alice))
            .await
            .unwrap();
        assert_eq!(&record_of(answer), stored, "{kind:?}");
    }
    let request = DirectoryRequest::FetchBundle {
        account_id: alice.account_id_bytes(),
        device_id: 1,
    };
    let mut handed_out = Vec::new();
    for _ in 0..2 {
        match reader
            .directory_request(peer, request.clone())
            .await
            .unwrap()
        {
            DirectoryResponse::FetchBundle {
                bundle: fetched_bundle,
                one_time_prekey,
            } => {
                assert_eq!(*fetched_bundle, bundle);
                handed_out.push(one_time_prekey.expect("the pool holds 20 keys").id);
            }
            other => panic!("expected a bundle, got {other:?}"),
        }
    }
    assert_ne!(
        handed_out[0], handed_out[1],
        "a one-time key is handed out once"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_record_survives_a_restart_of_the_node() {
    let data = private_tempdir().unwrap();
    let alice = Account::alice();
    let doc = alice.doc(1, &[SERVED_NETWORK]);
    {
        let mut server = open_node(data.path());
        let addr = server.listen_addr("/tcp/");
        let mut client = TestClient::new();
        let peer = client.connect(&addr).await;
        let answer = client
            .directory_request(peer, publish(RecordKind::IdentityDoc, doc.clone()))
            .await;
        assert_eq!(
            answer.unwrap(),
            DirectoryResponse::PublishRecord { version: 1 }
        );
        assert!(server.stop_gracefully().success());
    }
    let server = open_node(data.path());
    let addr = server.listen_addr("/tcp/");
    let mut client = TestClient::new();
    let peer = client.connect(&addr).await;
    let answer = client
        .directory_request(peer, fetch(RecordKind::IdentityDoc, &alice))
        .await
        .unwrap();
    assert_eq!(record_of(answer), doc);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_node_started_without_the_admission_switch_refuses_a_first_identity_over_the_wire() {
    let data = private_tempdir().unwrap();
    let server = NodeProcess::spawn(data.path(), &["--listen", LISTEN_TCP]);
    let addr = server.listen_addr("/tcp/");
    let alice = Account::alice();

    let mut client = TestClient::new();
    let peer = client.connect(&addr).await;
    let answer = client
        .directory_request(
            peer,
            publish(RecordKind::IdentityDoc, alice.doc(1, &[SERVED_NETWORK])),
        )
        .await
        .unwrap();
    assert_eq!(
        answer,
        DirectoryResponse::error(ErrorCode::RegistrationClosed)
    );
    let answer = client
        .directory_request(peer, fetch(RecordKind::IdentityDoc, &alice))
        .await
        .unwrap();
    assert_eq!(answer, DirectoryResponse::error(ErrorCode::NotFound));
}

#[tokio::test(flavor = "multi_thread")]
async fn the_identity_quota_of_the_flags_is_enforced_over_the_wire() {
    let data = private_tempdir().unwrap();
    let server = NodeProcess::spawn(
        data.path(),
        &[
            "--listen",
            LISTEN_TCP,
            "--allow-new-identities",
            "--max-identities",
            "1",
            "--served-network",
            SERVED_NETWORK_HEX,
        ],
    );
    let addr = server.listen_addr("/tcp/");
    let mut client = TestClient::new();
    let peer = client.connect(&addr).await;
    let first = client
        .directory_request(
            peer,
            publish(
                RecordKind::IdentityDoc,
                Account::alice().doc(1, &[SERVED_NETWORK]),
            ),
        )
        .await
        .unwrap();
    assert_eq!(first, DirectoryResponse::PublishRecord { version: 1 });
    let second = client
        .directory_request(
            peer,
            publish(
                RecordKind::IdentityDoc,
                Account::bob().doc(1, &[SERVED_NETWORK]),
            ),
        )
        .await
        .unwrap();
    assert_eq!(second, DirectoryResponse::error(ErrorCode::QuotaExceeded));
}

// The request bucket is the mailbox protocol's (ADR 0014 section 2.1).

struct Served {
    addr: Multiaddr,
    _stop: oneshot::Sender<()>,
    _data: tempfile::TempDir,
}

/// An in-process node that serves the directory and `/pigeon/mailbox/1`, with
/// `extra_args`.
async fn serve_both(extra_args: &[&str]) -> Served {
    let data = private_tempdir().unwrap();
    let mut args = vec!["pigeon-node", "--listen", LISTEN_TCP, "--data-dir"];
    args.push(data.path().to_str().unwrap());
    args.extend_from_slice(extra_args);
    let config = Config::try_parse_from(args).unwrap();
    config.validate().unwrap();
    let identity = next_node_identity();
    let peer_id = identity.peer_id();
    let stores = DirectoryStores::open_for(&config, &peer_id).unwrap();
    let mailboxes = Arc::new(
        SqliteMailboxStore::open(&data.path().join("mailboxes.db"), config.store_limits()).unwrap(),
    );
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let mailbox_v1 = mailbox_v1::wiring::build(
        &config,
        &mailboxes,
        &stores,
        &peer_id,
        &clock,
        crate::common::test_nonce_source(),
    )
    .unwrap();
    let node = Node::with_identity(&config, &identity.keypair, &identity.own)
        .unwrap()
        .serving_directory(stores.service())
        .serving_mailbox_v1(mailbox_v1.service);
    run_node(node, data).await
}

/// Runs `node` until the returned [`Served`] is dropped and waits until it
/// listens.
async fn run_node(node: Node, data: tempfile::TempDir) -> Served {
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
        _stop: stop,
        _data: data,
    }
}

/// Sends the mailbox probe (a read challenge, which costs a request of the
/// bucket and nothing else) and reports whether the node answered it.
async fn mailbox_probe_answered(client: &mut TestClient, node: PeerId) -> bool {
    client
        .request_v1(node, probe_request())
        .await
        .is_ok_and(|response| is_probe_answer(&response))
}

/// Whether `answered` stays within what a bucket of `burst` and one request per
/// second can have answered after `seconds`. Time only raises the bound, so a
/// slow machine can never fail a test that asserts "at most this many" (the
/// refill arithmetic is proven with injected time in `request_limiter.rs`).
fn within_rate(answered: u32, burst: u32, seconds: f64) -> bool {
    f64::from(answered) <= f64::from(burst) + seconds
}

/// Sends `requests` directory fetches one after the other and counts the
/// answers; a request over the rate limit gets none.
async fn directory_answered(
    client: &mut TestClient,
    node: PeerId,
    alice: &Account,
    requests: u32,
) -> u32 {
    let mut answered = 0;
    for _ in 0..requests {
        if client
            .directory_request(node, fetch(RecordKind::Profile, alice))
            .await
            .is_ok()
        {
            answered += 1;
        }
    }
    answered
}

#[tokio::test(flavor = "multi_thread")]
async fn directory_and_mailbox_requests_spend_one_bucket_per_connection() {
    const BURST: u32 = 3;
    const FLOOD_PAIRS: u32 = 15;
    let node = serve_both(&["--requests-per-second", "1", "--request-burst", "3"]).await;
    let alice = Account::alice();
    let started = Instant::now();
    let mut client = TestClient::new();
    let peer = client.connect(&node.addr).await;

    // Two mailbox requests and one directory request use the burst of three:
    // the burst is there from the first instant, so none of them is refused.
    assert!(mailbox_probe_answered(&mut client, peer).await);
    assert!(mailbox_probe_answered(&mut client, peer).await);
    let answer = client
        .directory_request(peer, fetch(RecordKind::Profile, &alice))
        .await
        .unwrap();
    assert_eq!(answer, DirectoryResponse::error(ErrorCode::NotFound));

    // A flood of both protocols, 10 times the burst. One bucket serves both, so
    // the total answered stays within the burst plus what the rate earned
    // meanwhile; a bucket per protocol would answer a second burst.
    let mut answered = BURST;
    for _ in 0..FLOOD_PAIRS {
        answered += directory_answered(&mut client, peer, &alice, 1).await;
        answered += u32::from(mailbox_probe_answered(&mut client, peer).await);
    }
    let seconds = started.elapsed().as_secs_f64();
    assert!(
        within_rate(answered, BURST, seconds),
        "{answered} of {} requests answered in {seconds:.2}s over the two protocols",
        BURST + 2 * FLOOD_PAIRS
    );

    // Another connection has a bucket of its own, full whatever the first spent.
    let mut other = TestClient::new();
    let other_peer = other.connect(&node.addr).await;
    assert_eq!(
        directory_answered(&mut other, other_peer, &alice, BURST).await,
        BURST
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_configured_peer_is_not_rate_limited_on_the_directory_protocol_and_others_are() {
    const BURST: u32 = 3;
    const FLOOD: u32 = 30;
    let friend_identity = next_node_identity();
    let listed = friend_identity.peer_id();
    // The address is never dialed successfully: the node matches the peer id
    // that the handshake of the incoming connection authenticated.
    let peer_flag = format!("/ip4/127.0.0.1/tcp/1/p2p/{listed}");
    let node = serve_both(&[
        "--requests-per-second",
        "1",
        "--request-burst",
        "3",
        "--peer",
        &peer_flag,
    ])
    .await;
    let alice = Account::alice();

    let mut friend = TestClient::node(&friend_identity);
    let friend_peer = friend.connect(&node.addr).await;
    for _ in 0..10 {
        let answer = friend
            .directory_request(friend_peer, fetch(RecordKind::Profile, &alice))
            .await
            .unwrap();
        assert_eq!(answer, DirectoryResponse::error(ErrorCode::NotFound));
    }

    let started = Instant::now();
    let mut stranger = TestClient::new();
    let stranger_peer = stranger.connect(&node.addr).await;
    assert_eq!(
        directory_answered(&mut stranger, stranger_peer, &alice, BURST).await,
        BURST
    );
    let answered = BURST + directory_answered(&mut stranger, stranger_peer, &alice, FLOOD).await;
    let seconds = started.elapsed().as_secs_f64();
    assert!(
        within_rate(answered, BURST, seconds),
        "{answered} of {} requests answered in {seconds:.2}s: the stranger was not limited",
        BURST + FLOOD
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_node_without_a_directory_service_answers_nothing_on_the_protocol() {
    let data = private_tempdir().unwrap();
    let config = Config::try_parse_from([
        "pigeon-node",
        "--listen",
        LISTEN_TCP,
        "--data-dir",
        data.path().to_str().unwrap(),
    ])
    .unwrap();
    let identity = next_node_identity();
    let node = Node::with_identity(&config, &identity.keypair, &identity.own).unwrap();
    let (_stop, stopped) = oneshot::channel::<()>();
    let (events, mut report) = mpsc::unbounded_channel();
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
    let mut client = TestClient::new();
    let peer = client.connect(&addr).await;
    let answer = client
        .directory_request(peer, fetch(RecordKind::Profile, &Account::alice()))
        .await;
    assert!(answer.is_err());
}

/// Verifications held on other threads until it is dropped: the one permit of a
/// gate of one permit and one waiting place, and the place.
struct FullGate {
    releases: Vec<std::sync::mpsc::Sender<()>>,
    threads: Vec<JoinHandle<()>>,
}

impl FullGate {
    /// The longest a wait for the gate's counts lasts; it only stops a hang.
    const HANG_GUARD: Duration = Duration::from_secs(30);

    fn fill(gate: &NodeGate, account: &Account) -> Self {
        let mut full = Self {
            releases: Vec::new(),
            threads: Vec::new(),
        };
        full.hold(gate, account);
        Self::wait_until(|| gate.permits_out_for_tests() == 1);
        full.hold(gate, account);
        Self::wait_until(|| gate.queued_for_tests() == 1);
        full
    }

    fn hold(&mut self, gate: &NodeGate, account: &Account) {
        let (release, released) = std::sync::mpsc::channel::<()>();
        let (gate, keys, record) = (
            gate.clone(),
            account.keys().clone(),
            account.profile(1, "holder"),
        );
        self.threads.push(thread::spawn(move || {
            let mut slot = gate.slot();
            VerifiedProfile::verify_gated(&record, &keys, None, &mut slot).unwrap();
            // Returns when the sender is dropped: the release.
            let _ = released.recv();
        }));
        self.releases.push(release);
    }

    fn wait_until(condition: impl Fn() -> bool) {
        let deadline = Instant::now() + Self::HANG_GUARD;
        while !condition() {
            assert!(Instant::now() < deadline, "the gate did not fill");
            thread::sleep(Duration::from_millis(1));
        }
    }
}

impl Drop for FullGate {
    fn drop(&mut self) {
        self.releases.clear();
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
    }
}

/// An in-process node that serves the directory over `gate`, which the test
/// holds: a node of the product builds its own from its flags and has nothing a
/// test could fill.
async fn serve_directory_over(gate: &NodeGate) -> Served {
    let data = private_tempdir().unwrap();
    let config = Config::try_parse_from([
        "pigeon-node",
        "--listen",
        LISTEN_TCP,
        "--data-dir",
        data.path().to_str().unwrap(),
        "--allow-new-identities",
        "--max-identities",
        "10",
        "--served-network",
        SERVED_NETWORK_HEX,
    ])
    .unwrap();
    config.validate().unwrap();
    let identity = next_node_identity();
    let peer_id = identity.peer_id();
    let stores = DirectoryStores::open(
        &config.data_dir.join(DIRECTORY_DB_FILE),
        &peer_id,
        config.identity_admission.policy().unwrap(),
        config.prekey_limits().unwrap(),
        HandleStoreSetup {
            config: config.handles.config(config.max_total_bytes).unwrap(),
            clock: Arc::new(SystemClock),
        },
        gate,
        PublishLimits::of_config(&config).unwrap(),
    )
    .unwrap();
    let node = Node::with_identity(&config, &identity.keypair, &identity.own)
        .unwrap()
        .serving_directory(stores.service());
    run_node(node, data).await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_publish_over_a_full_queue_gets_no_answer_on_the_wire() {
    let gate = Arc::new(VerificationGate::for_tests(
        NonZeroUsize::MIN,
        NonZeroUsize::MIN,
    ));
    let node = serve_directory_over(&gate).await;
    let alice = Account::alice();
    let mut client = TestClient::new();
    let peer = client.connect(&node.addr).await;
    let first = alice.doc(1, &[SERVED_NETWORK]);
    assert_eq!(
        client
            .directory_request(peer, publish(RecordKind::IdentityDoc, first))
            .await
            .unwrap(),
        DirectoryResponse::PublishRecord { version: 1 }
    );
    let update = alice.doc(2, &[SERVED_NETWORK]);
    let full = FullGate::fill(&gate, &alice);

    // The publish needs a signature check and finds no place: the stream ends
    // with no answer (an `INTERNAL` would be an `Ok`), and a fetch is answered.
    let dropped = client
        .directory_request(peer, publish(RecordKind::IdentityDoc, update.clone()))
        .await;
    let fetched = client
        .directory_request(peer, fetch(RecordKind::IdentityDoc, &alice))
        .await;

    assert!(dropped.is_err(), "the publish was answered: {dropped:?}");
    assert!(matches!(fetched, Ok(DirectoryResponse::FetchRecord { .. })));
    drop(full);
    assert_eq!(
        client
            .directory_request(peer, publish(RecordKind::IdentityDoc, update))
            .await
            .unwrap(),
        DirectoryResponse::PublishRecord { version: 2 }
    );
}
