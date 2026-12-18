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
    identity::NodeKeypair,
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

use super::WAIT;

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
    serve_v1_as(extra_args, confirms, &crate::common::test_node_keypair())
        .await
        .0
}

/// Like [`serve_v1_with`] with the identity `keypair`, and returns the event
/// feed of the node as well (a test that lists the identity of a peer needs it).
pub async fn serve_v1_as(
    extra_args: &[&str],
    confirms: Arc<dyn ConfirmState>,
    keypair: &NodeKeypair,
) -> (Served, mpsc::UnboundedReceiver<NodeEvent>) {
    serve_v1_reading_through(extra_args, confirms, keypair, |store| store).await
}

/// Like [`serve_v1_as`], and the blobs a `Get` returns are read through the
/// store `reads` makes of the node's own: a test that must hold a `Get` in the
/// middle of its job (to fill a budget with it) wraps the store with a gate.
pub async fn serve_v1_reading_through(
    extra_args: &[&str],
    confirms: Arc<dyn ConfirmState>,
    keypair: &NodeKeypair,
    reads_store: impl FnOnce(Arc<dyn MailboxStore>) -> Arc<dyn MailboxStore>,
) -> (Served, mpsc::UnboundedReceiver<NodeEvent>) {
    let mut args = vec!["pigeon-node", "--listen", "/ip4/127.0.0.1/tcp/0"];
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
            config.challenge_limits(),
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
    let node = Node::with_identity(&config, keypair)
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
    let addr = loop {
        if let NodeEvent::Listening(addr) = tokio::time::timeout(WAIT, report.recv())
            .await
            .unwrap()
            .unwrap()
        {
            break addr;
        }
    };
    (
        Served {
            addr,
            store,
            clock,
            _dir: dir,
            _stop: stop,
        },
        report,
    )
}
