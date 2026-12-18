// SPDX-License-Identifier: AGPL-3.0-only
//! The share of publish requests one source prefix may have in flight (spec 4.5):
//! a real in-process node on a real `SQLite` file, real libp2p connections over
//! loopback, real signed records.
//!
//! Loopback is one source prefix, so every client of these tests shares one
//! share: the cases of two prefixes are unit tests of `PublishShares`
//! (`src/directory/publish_shares/tests.rs`). A publish is held in flight with
//! the verification gate of the node: the test holds its one permit on another
//! thread, so the publish of the first client parks in the wait queue with the
//! share in hand, and nothing but the release of the permit ends it. No test
//! sleeps to order two events: each waits for a count to be reached.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup is a
// test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::common;

use std::{
    num::NonZeroUsize,
    sync::Arc,
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use clap::Parser as _;
use common::fixture::next_node_identity;
use common::records::{Account, Device, SERVED_NETWORK, SERVED_NETWORK_HEX};
use common::{TestClient, WAIT};
use libp2p::{Multiaddr, PeerId, request_response::OutboundFailure};
use pigeon_crypto::identity_records::profile::VerifiedProfile;
use pigeon_crypto::signature_gate::VerificationGate;
use pigeon_node::directory::{NodeGate, PublishLimits};
use pigeon_node::{
    config::Config,
    directory::{DIRECTORY_DB_FILE, DirectoryStores},
    node::{Node, NodeEvent},
    records::handle_entry::HandleStoreSetup,
};
use pigeon_platform::clock::SystemClock;
use pigeon_proto::directory::{DirectoryRequest, DirectoryResponse, ErrorCode, RecordKind};
use tokio::sync::{mpsc, oneshot};

/// The verification limit the share of the node under test is clamped to.
const VERIFICATIONS: usize = 256;

const LISTEN_TCP: &str = "/ip4/127.0.0.1/tcp/0";

/// The longest a wait for a count lasts; it only stops a hang.
const HANG_GUARD: Duration = Duration::from_secs(30);

/// A node that is up while this is alive.
struct Served {
    addr: Multiaddr,
    _stop: oneshot::Sender<()>,
    _data: tempfile::TempDir,
}

/// An in-process node that serves the directory over `gate` (which the test
/// holds) with `share` publishes per source prefix, and the extra command line
/// `args`.
async fn serve(gate: &NodeGate, share: usize, args: &[String]) -> Served {
    let data = tempfile::tempdir().unwrap();
    let mut command = vec![
        "pigeon-node".to_owned(),
        "--listen".to_owned(),
        LISTEN_TCP.to_owned(),
        "--data-dir".to_owned(),
        data.path().to_str().unwrap().to_owned(),
        "--allow-new-identities".to_owned(),
        "--max-identities".to_owned(),
        "10".to_owned(),
        "--served-network".to_owned(),
        SERVED_NETWORK_HEX.to_owned(),
    ];
    command.extend_from_slice(args);
    let config = Config::try_parse_from(command).unwrap();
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
        PublishLimits::new(
            NonZeroUsize::new(share).unwrap(),
            NonZeroUsize::new(VERIFICATIONS).unwrap(),
        ),
    )
    .unwrap();
    let node = Node::with_identity(&config, &identity.keypair, &identity.own)
        .unwrap()
        .serving_directory(stores.service());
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

/// The one permit of a gate of one permit, held on another thread until this is
/// dropped.
struct HeldPermit {
    release: Option<std::sync::mpsc::Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

impl HeldPermit {
    async fn take(gate: &NodeGate, account: &Account) -> Self {
        let (release, released) = std::sync::mpsc::channel::<()>();
        let (held_gate, keys, record) = (
            gate.clone(),
            account.keys().clone(),
            account.profile(1, "holder"),
        );
        let thread = thread::spawn(move || {
            let mut slot = held_gate.slot();
            VerifiedProfile::verify_gated(&record, &keys, None, &mut slot).unwrap();
            // Returns when the sender is dropped: the release.
            let _ = released.recv();
        });
        wait_until("the permit is held", || gate.permits_out_for_tests() == 1).await;
        Self {
            release: Some(release),
            thread: Some(thread),
        }
    }
}

impl Drop for HeldPermit {
    fn drop(&mut self) {
        self.release.take();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Returns when `condition` holds; the only deadline is [`HANG_GUARD`]. It waits
/// without blocking its worker: the node and the clients run on tokio tasks.
async fn wait_until(what: &str, condition: impl Fn() -> bool) {
    let deadline = Instant::now() + HANG_GUARD;
    while !condition() {
        assert!(Instant::now() < deadline, "hang guard: {what}");
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
}

fn publish(kind: RecordKind, record: Vec<u8>) -> DirectoryRequest {
    DirectoryRequest::PublishRecord { kind, record }
}

fn fetch(kind: RecordKind, account: &Account) -> DirectoryRequest {
    DirectoryRequest::FetchRecord {
        kind,
        account_id: account.account_id_bytes(),
    }
}

type Outcome = Result<DirectoryResponse, OutboundFailure>;

/// A node with one publish of one client in flight: the identity document of
/// alice is stored, the one permit of the gate is held by the test, and a profile
/// publish of the first client waits in the queue with its share.
struct InFlight {
    node: Served,
    gate: NodeGate,
    alice: Account,
    /// The exact bytes of the profile the first client publishes (version 1).
    /// Kept, not signed again: the classical signature is randomized, so a
    /// second signing of the same fields gives other bytes.
    first_record: Vec<u8>,
    permit: HeldPermit,
    first: tokio::task::JoinHandle<(TestClient, Outcome)>,
}

impl InFlight {
    async fn start(share: usize, args: &[String], publisher: TestClient) -> Self {
        let gate = Arc::new(VerificationGate::for_tests(
            NonZeroUsize::MIN,
            NonZeroUsize::new(4).unwrap(),
        ));
        let node = serve(&gate, share, args).await;
        let alice = Account::alice();
        let mut first = publisher;
        let peer = first.connect(&node.addr).await;
        assert_eq!(
            first
                .directory_request(
                    peer,
                    publish(RecordKind::IdentityDoc, alice.doc(1, &[SERVED_NETWORK]))
                )
                .await
                .unwrap(),
            DirectoryResponse::PublishRecord { version: 1 }
        );
        let permit = HeldPermit::take(&gate, &alice).await;
        let first_record = alice.profile(1, "Alice");
        let request = publish(RecordKind::Profile, first_record.clone());
        let first = tokio::spawn(async move {
            let outcome = first.directory_request(peer, request).await;
            (first, outcome)
        });
        wait_until("the first publish waits in the queue", || {
            gate.queued_for_tests() == 1
        })
        .await;
        Self {
            node,
            gate,
            alice,
            first_record,
            permit,
            first,
        }
    }

    /// A new client, with a new peer id, from the same source prefix.
    async fn newcomer(&self) -> (TestClient, PeerId) {
        let mut client = TestClient::new();
        let peer = client.connect(&self.node.addr).await;
        (client, peer)
    }

    /// Releases the permit and returns what the first publish was answered, with
    /// the node, which stays up.
    async fn finish(self) -> (Outcome, Served) {
        let Self {
            node,
            permit,
            first,
            ..
        } = self;
        drop(permit);
        (first.await.unwrap().1, node)
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_publish_over_the_share_is_dropped_unanswered_and_reaches_no_store() {
    let flight = InFlight::start(1, &[], TestClient::new()).await;
    let (mut second, peer) = flight.newcomer().await;
    let over = publish(RecordKind::Profile, flight.alice.profile(2, "Alice"));

    let dropped = second.directory_request(peer, over).await;

    // The stream ends with no answer (an `INTERNAL` would be an `Ok`), and the
    // publish took no place in the queue: only the first one waits.
    assert!(dropped.is_err(), "the publish was answered: {dropped:?}");
    assert_eq!(flight.gate.queued_for_tests(), 1);
    let alice = Account::alice();
    let first_record = flight.first_record.clone();
    let (answered, node) = flight.finish().await;
    assert_eq!(
        answered.unwrap(),
        DirectoryResponse::PublishRecord { version: 1 }
    );

    // Nothing of the dropped publish reached a store: the profile is the first,
    // byte for byte as its client sent it.
    let mut reader = TestClient::new();
    let reader_peer = reader.connect(&node.addr).await;
    let stored = reader
        .directory_request(reader_peer, fetch(RecordKind::Profile, &alice))
        .await
        .unwrap();
    assert_eq!(
        stored,
        DirectoryResponse::FetchRecord {
            record: first_record
        }
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_fetch_is_served_while_every_permit_and_the_whole_share_are_held() {
    let flight = InFlight::start(1, &[], TestClient::new()).await;
    let (mut reader, peer) = flight.newcomer().await;
    assert_eq!(
        flight.gate.permits_out_for_tests(),
        1,
        "every permit is held"
    );

    let record = reader
        .directory_request(peer, fetch(RecordKind::IdentityDoc, &flight.alice))
        .await;
    let bundle = reader
        .directory_request(
            peer,
            DirectoryRequest::FetchBundle {
                account_id: flight.alice.account_id_bytes(),
                device_id: 1,
            },
        )
        .await;

    assert!(matches!(record, Ok(DirectoryResponse::FetchRecord { .. })));
    assert_eq!(
        bundle.unwrap(),
        DirectoryResponse::error(ErrorCode::NotFound)
    );
    flight.finish().await.0.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_new_peer_id_on_the_same_prefix_gets_no_new_share() {
    let flight = InFlight::start(1, &[], TestClient::new()).await;

    // Three more clients, each with a fresh peer id and its own connection:
    // none of them gets a share of its own, because the key is the prefix.
    for version in 2..5 {
        let (mut client, peer) = flight.newcomer().await;
        let dropped = client
            .directory_request(
                peer,
                publish(RecordKind::Profile, flight.alice.profile(version, "Alice")),
            )
            .await;
        assert!(dropped.is_err(), "version {version}: {dropped:?}");
    }

    assert_eq!(flight.gate.queued_for_tests(), 1);
    flight.finish().await.0.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn closing_the_connection_does_not_free_a_slot_while_its_job_runs() {
    let flight = InFlight::start(1, &[], TestClient::new()).await;

    // The first client goes away while its publish waits: aborting the task drops
    // the client, which closes its connection. The job of the node goes on.
    flight.first.abort();
    let (mut client, peer) = flight.newcomer().await;
    let dropped = client
        .directory_request(
            peer,
            publish(RecordKind::Profile, flight.alice.profile(2, "Alice")),
        )
        .await;

    assert!(dropped.is_err(), "a closed connection freed its place");
    assert_eq!(flight.gate.queued_for_tests(), 1);

    // When the job is over the place is free again: the retry is taken.
    drop(flight.permit);
    let retry = publish(RecordKind::Profile, flight.alice.profile(3, "Alice"));
    let deadline = Instant::now() + HANG_GUARD;
    loop {
        if let Ok(answer) = client.directory_request(peer, retry.clone()).await {
            assert_eq!(answer, DirectoryResponse::PublishRecord { version: 3 });
            break;
        }
        assert!(Instant::now() < deadline, "the place was never freed");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_publisher_going_one_after_another_is_never_dropped() {
    let gate = Arc::new(VerificationGate::for_tests(
        NonZeroUsize::MIN,
        NonZeroUsize::new(4).unwrap(),
    ));
    let node = serve(&gate, 1, &[]).await;
    let (alice, device) = (Account::alice(), Device::new(1));
    let mut client = TestClient::new();
    let peer = client.connect(&node.addr).await;

    // The four steps of a real first publish, each sent once the answer of the
    // one before is in: a share of one is enough for a client that does not
    // overlap its requests.
    let steps = [
        publish(RecordKind::IdentityDoc, alice.doc(1, &[SERVED_NETWORK])),
        publish(RecordKind::DeviceList, alice.list(1, &device)),
        DirectoryRequest::PublishBundle(Box::new(alice.bundle(&device, 1))),
        DirectoryRequest::PublishPrekeys(Box::new(alice.batch(&peer, &device, 1, 5))),
    ];
    for (number, step) in steps.into_iter().enumerate() {
        let answer = client.directory_request(peer, step).await;
        assert!(
            matches!(answer, Ok(ref response) if !matches!(response, DirectoryResponse::Error { .. })),
            "step {number}: {answer:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_configured_peer_has_no_exemption_from_the_share() {
    let peer_identity = next_node_identity();
    let configured = peer_identity.peer_id();
    let peer_flag = vec![
        "--peer".to_owned(),
        format!("/ip4/127.0.0.1/tcp/1/p2p/{configured}"),
    ];
    let flight = InFlight::start(1, &peer_flag, TestClient::new()).await;

    // The client the node was told to trust over `--peer` shares the prefix and
    // its share like any other: its publish is over the share too.
    let mut peer_client = TestClient::node(&peer_identity);
    let peer = peer_client.connect(&flight.node.addr).await;
    let dropped = peer_client
        .directory_request(
            peer,
            publish(RecordKind::Profile, flight.alice.profile(2, "Alice")),
        )
        .await;

    // Dropped at once, not queued: an exempt peer would be queued behind the first
    // publish and end by the 30 s request timeout of the client, which is an
    // error too, so the queue count and the kind of error are what show it.
    assert!(
        matches!(dropped, Err(ref error) if !matches!(error, OutboundFailure::Timeout)),
        "a configured peer was exempt: {dropped:?}"
    );
    assert_eq!(
        flight.gate.queued_for_tests(),
        1,
        "the publish of a configured peer reached the queue"
    );
    flight.finish().await.0.unwrap();
}
