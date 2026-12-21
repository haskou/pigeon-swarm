// SPDX-License-Identifier: AGPL-3.0-only
//! An in-process node that serves `/pigeon/mailbox/1` over loopback TCP, on a
//! real `SQLite` file and the real challenge book, with a clock the test moves
//! by hand. The wiring is the one of `main` (`mailbox_v1_service`).
#![allow(dead_code, reason = "each test binary uses a subset")]

use std::sync::Arc;

use clap::Parser as _;
use libp2p::Multiaddr;
use pigeon_node::{
    challenge::ChallengeBook,
    config::Config,
    mailbox_v1::{
        MailboxV1Service, WriteParts, WriteService,
        replay::{ConfirmState, MemoryConfirmState},
    },
    node::{Node, NodeEvent},
    read_auth::MailboxReadAuth,
    registration::RegistrationService,
    store::{MailboxStore, SqliteMailboxStore},
};
use pigeon_platform::clock::ManualClock;
use tokio::sync::{mpsc, oneshot};

use super::{
    WAIT,
    fixture::{NodeIdentity, next_node_identity, node_identity},
    proof_peer::Wire,
};

/// Flags of a node that admits two new mailboxes.
pub const OPEN: &[&str] = &["--mailbox-admission", "open", "--max-mailboxes", "2"];

/// A running node; dropping it stops the node.
pub struct Served {
    pub addr: Multiaddr,
    pub store: Arc<SqliteMailboxStore>,
    pub clock: Arc<ManualClock>,
    _dir: tempfile::TempDir,
    _stop: oneshot::Sender<()>,
}

/// Starts a node with `extra_args` as flags, on which nothing is confirmed (a
/// confirm state of its own that no test changes).
pub async fn serve_v1(extra_args: &[&str]) -> Served {
    serve_v1_with(extra_args, Arc::new(MemoryConfirmState::new())).await
}

/// Starts a node with `extra_args` as flags and `confirms` as the confirm floor
/// and confirmed set of its mailboxes.
pub async fn serve_v1_with(extra_args: &[&str], confirms: Arc<dyn ConfirmState>) -> Served {
    serve_v1_as(extra_args, confirms, &next_node_identity())
        .await
        .0
}

/// Like [`serve_v1_with`] with the identity `identity`, and returns the event
/// feed of the node as well (a test that lists the identity of a peer needs it).
pub async fn serve_v1_as(
    extra_args: &[&str],
    confirms: Arc<dyn ConfirmState>,
    identity: &NodeIdentity,
) -> (Served, mpsc::UnboundedReceiver<NodeEvent>) {
    serve_v1_reading_through(extra_args, confirms, identity, |store| store).await
}

/// Like [`serve_v1_as`], and the blobs a `Get` returns are read through the
/// store `reads` makes of the node's own: a test that must hold a `Get` in the
/// middle of its job (to fill a budget with it) wraps the store with a gate.
pub async fn serve_v1_reading_through(
    extra_args: &[&str],
    confirms: Arc<dyn ConfirmState>,
    identity: &NodeIdentity,
    reads_store: impl FnOnce(Arc<dyn MailboxStore>) -> Arc<dyn MailboxStore>,
) -> (Served, mpsc::UnboundedReceiver<NodeEvent>) {
    let (served, report, _) =
        serve_listening(&[TCP], extra_args, confirms, identity, reads_store).await;
    (served, report)
}

const TCP: &str = "/ip4/127.0.0.1/tcp/0";
const QUIC: &str = "/ip4/127.0.0.1/udp/0/quic-v1";

/// A node of the public instance with the fixture identity A on loopback TCP
/// and QUIC, which serves `/pigeon/mailbox/1` to clients and the proof
/// exchange to nodes.
pub struct ProofNode {
    /// The key of the node, which a proof it sends verifies for.
    pub key: [u8; 32],
    tcp: Multiaddr,
    quic: Multiaddr,
    _served: Served,
    _events: mpsc::UnboundedReceiver<NodeEvent>,
}

impl ProofNode {
    /// The listen address over `wire`.
    pub fn addr(&self, wire: Wire) -> &Multiaddr {
        match wire {
            Wire::Tcp => &self.tcp,
            Wire::Quic => &self.quic,
        }
    }
}

/// Starts the node of [`ProofNode`] with `extra_args` as flags.
pub async fn serve_proof_node(extra_args: &[&str]) -> ProofNode {
    let identity = node_identity(0);
    let (served, events, addrs) = serve_listening(
        &[TCP, QUIC],
        extra_args,
        Arc::new(MemoryConfirmState::new()),
        &identity,
        |store| store,
    )
    .await;
    let (quic, tcp): (Vec<_>, Vec<_>) = addrs
        .into_iter()
        .partition(|addr| addr.to_string().contains("quic-v1"));
    let (tcp, quic) = (tcp[0].clone(), quic[0].clone());
    ProofNode {
        key: identity.keypair.public_bytes(),
        tcp,
        quic,
        _served: served,
        _events: events,
    }
}

async fn serve_listening(
    listens: &[&str],
    extra_args: &[&str],
    confirms: Arc<dyn ConfirmState>,
    identity: &NodeIdentity,
    reads_store: impl FnOnce(Arc<dyn MailboxStore>) -> Arc<dyn MailboxStore>,
) -> (Served, mpsc::UnboundedReceiver<NodeEvent>, Vec<Multiaddr>) {
    let mut args = vec!["pigeon-node"];
    for listen in listens {
        args.extend(["--listen", listen]);
    }
    args.extend_from_slice(extra_args);
    let config = Config::try_parse_from(args).unwrap();
    config.validate().unwrap();

    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(
        SqliteMailboxStore::open(&dir.path().join("mailboxes.db"), config.store_limits()).unwrap(),
    );
    let clock = Arc::new(ManualClock::at_unix_secs(1_800_000_000));
    let challenges = Arc::new(
        ChallengeBook::new(
            config.challenge_limits().unwrap(),
            clock.clone(),
            crate::common::test_nonce_source(),
        )
        .unwrap(),
    );
    let reads = MailboxReadAuth::new(store.clone(), challenges).unwrap();
    let writes = WriteService::new(WriteParts {
        registry: store.clone(),
        store: store.clone(),
        confirms,
        clock: clock.clone(),
        window: config.write.replay_window().unwrap(),
    })
    .unwrap();
    let service = MailboxV1Service::new(
        RegistrationService::new(store.clone(), config.admission_policy(), clock.clone()),
        Arc::new(reads),
        writes,
        reads_store(store.clone()),
    );
    let node = Node::with_identity(&config, &identity.keypair, &identity.own)
        .unwrap()
        .serving_mailbox_v1(service);
    let (stop, stopped) = oneshot::channel::<()>();
    let (events, mut report) = mpsc::unbounded_channel();
    tokio::spawn(node.run(
        async move {
            let _ = stopped.await;
        },
        events,
    ));
    let mut addrs = Vec::new();
    while addrs.len() < listens.len() {
        if let NodeEvent::Listening(addr) = tokio::time::timeout(WAIT, report.recv())
            .await
            .unwrap()
            .unwrap()
        {
            addrs.push(addr);
        }
    }
    (
        Served {
            addr: addrs[0].clone(),
            store,
            clock,
            _dir: dir,
            _stop: stop,
        },
        report,
        addrs,
    )
}
