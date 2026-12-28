// SPDX-License-Identifier: AGPL-3.0-only
//! A node with the intro queues wired by the production function
//! (`pigeon_node::mailbox_v1::wiring::build_public`, the one `main` calls), on real
//! `SQLite` files, with a clock the test moves by hand. Accounts are published
//! to its directory with real signed records, so the custodian lookup, the
//! queue key, the read proof check and the purge hook are all the real ones.
#![allow(dead_code, reason = "each test binary uses a subset")]

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use clap::Parser as _;
use libp2p::{Multiaddr, PeerId};
use pigeon_crypto::{clock::Clock, intro_queue_key::intro_queue_key};
use pigeon_node::{
    config::Config,
    connection_gate::{SourceKeys, SourcePrefix},
    directory::{Admitted, DirectoryStores, Requester},
    intro::IntroService,
    mailbox_v1::{
        MailboxV1Service, Peers,
        wiring::{NodeShared, build_public},
    },
    networks::{ClientNetworks, NetworksError, open_networks},
    node::{Node, NodeEvent},
    store::SqliteMailboxStore,
};
use pigeon_platform::clock::ManualClock;
use pigeon_proto::directory::{DirectoryRequest, DirectoryResponse, RecordKind};
use pigeon_proto::{
    challenge::ChallengeNonce,
    mailbox_v1::{
        ChallengeRequest, ErrorCode, IntroQueueKey, IntroTicket, PutIntro, ReadIntro, Request,
        ReserveIntro, Response,
    },
};
use tokio::sync::{mpsc, oneshot};

use super::{
    WAIT,
    fixture::{NodeIdentity, next_node_identity},
    records::{Account, Device, SERVED_NETWORK},
};

/// A blob over the 4 KiB bucket an intro needs today (ADR 0021 section 2.7).
pub const INTRO_BLOB_BYTES: usize = 5000;

/// Flags of a node that admits new identities of the network the tests serve.
pub fn node_flags() -> Vec<String> {
    [
        "--listen",
        "/ip4/127.0.0.1/tcp/0",
        "--allow-new-identities",
        "--max-identities",
        "10",
    ]
    .map(str::to_owned)
    .to_vec()
}

/// The node, built the way `main` builds it.
pub struct IntroNode {
    dir: tempfile::TempDir,
    pub config: Config,
    pub clock: Arc<ManualClock>,
    pub peer: PeerId,
    identity: NodeIdentity,
    pub store: Arc<SqliteMailboxStore>,
    pub directory: DirectoryStores,
    pub intro: Arc<IntroService>,
    pub mailbox: MailboxV1Service,
    /// What the sets of stores of the node share.
    pub shared: NodeShared,
    /// The sets beside the public one, when the test opened them.
    pub networks: Option<ClientNetworks>,
    /// Checks at the drop of the node that nothing it logged at `info` or above
    /// holds a value a test planted.
    _log_watch: super::log_watch::Watch,
}

impl IntroNode {
    /// A node with the default flags of [`node_flags`] and `extra` after them.
    pub fn new(extra: &[&str]) -> Self {
        // A command of the owner refuses a directory that others can open.
        let dir = pigeon_platform::data_dir::private_tempdir().unwrap();
        Self::in_dir(dir, extra)
    }

    /// Like [`IntroNode::new`] on the data directory `dir` (a restart reuses it).
    pub fn in_dir(dir: tempfile::TempDir, extra: &[&str]) -> Self {
        let log_watch = super::log_watch::Watch::start();
        let mut args = vec!["pigeon-node".to_owned()];
        args.extend(node_flags());
        args.extend(extra.iter().map(|flag| (*flag).to_owned()));
        args.push("--data-dir".to_owned());
        args.push(dir.path().display().to_string());
        let config = Config::try_parse_from(args).unwrap();
        config.validate().unwrap();
        let identity = next_node_identity();
        let peer = identity.peer_id();
        let store = Arc::new(
            SqliteMailboxStore::open(&dir.path().join("mailboxes.db"), config.store_limits())
                .unwrap(),
        );
        let clock = Arc::new(ManualClock::at_unix_secs(1_800_000_000));
        let dyn_clock: Arc<dyn Clock> = clock.clone();
        let directory = DirectoryStores::open_for(&config, &peer).unwrap();
        let shared = NodeShared::new(
            &config,
            &peer,
            &dyn_clock,
            crate::common::test_nonce_source(),
        )
        .unwrap();
        let parts = build_public(&config, &shared, &store, &directory).unwrap();
        Self {
            dir,
            config,
            clock,
            peer,
            identity,
            store,
            directory,
            intro: parts.intro,
            mailbox: parts.service,
            shared,
            networks: None,
            _log_watch: log_watch,
        }
    }

    /// Opens the sets of the private networks of the flags, as `main` does for the
    /// networks whose key files open.
    pub fn open_networks(&self) -> Result<ClientNetworks, NetworksError> {
        let networks = self.config.private_networks().unwrap();
        let networks: Vec<_> = networks.iter().collect();
        open_networks(&self.config, &self.shared, &self.directory, &networks)
    }

    /// This node with those sets.
    pub fn with_networks(mut self) -> Self {
        self.networks = Some(self.open_networks().unwrap());
        self
    }

    /// Stops the node and returns its data directory, to start another on it.
    pub fn into_data_dir(self) -> tempfile::TempDir {
        self.dir
    }

    /// The data directory.
    pub fn data_dir(&self) -> &std::path::Path {
        self.dir.path()
    }

    /// Sends `request` to the directory as a requester from prefix 1.
    pub fn directory_request(&self, request: DirectoryRequest) -> DirectoryResponse {
        let service = self.directory.service();
        let requester = Requester {
            source: Some(SourceKeys::single_level(SourcePrefix::V4(1))),
            at: Instant::now(),
        };
        // The share is held until the answer is back, as the node's job holds it.
        let Admitted { request, share } = service
            .admit(&requester, request)
            .expect("one request at a time is within the share");
        let response = service
            .handle(&requester, request)
            .expect("the roomy test gate never drops a request");
        drop(share);
        response
    }

    fn published(&self, request: &DirectoryRequest) {
        let response = self.directory_request(request.clone());
        assert!(
            !matches!(response, DirectoryResponse::Error { .. }),
            "{request:?} gave {response:?}"
        );
    }

    /// Publishes the identity document, a list with `devices` as the active
    /// devices, and the bundle of each device: everything but a prekey batch, so
    /// the node is not yet the custodian of any device.
    pub fn publish_account(&self, account: &Account, devices: &[&Device]) {
        self.published(&DirectoryRequest::PublishRecord {
            kind: RecordKind::IdentityDoc,
            record: account.doc(1, &[SERVED_NETWORK]),
        });
        self.published(&DirectoryRequest::PublishRecord {
            kind: RecordKind::DeviceList,
            record: account.list_of(1, devices),
        });
        for device in devices {
            self.published(&DirectoryRequest::PublishBundle(Box::new(
                account.bundle(device, 1),
            )));
        }
    }

    /// Publishes the bundle of `device` (the list must name it).
    pub fn publish_account_bundle(&self, account: &Account, device: &Device) {
        self.published(&DirectoryRequest::PublishBundle(Box::new(
            account.bundle(device, 1),
        )));
    }

    /// Publishes a batch of one-time prekeys of `device` to this node, which
    /// makes it the custodian of that device.
    pub fn publish_prekeys(&self, account: &Account, device: &Device, sequence: u64) {
        let response = self.directory_request(DirectoryRequest::PublishPrekeys(Box::new(
            account.batch(&self.peer, device, sequence, 5),
        )));
        assert!(
            matches!(
                response,
                DirectoryResponse::PublishPrekeys { stored: 5, .. }
            ),
            "{response:?}"
        );
    }

    /// The whole account on this node: identity, list, bundle and prekeys of
    /// one device, so the node is its custodian.
    pub fn make_custodian(&self, account: &Account, device: &Device) {
        self.publish_account(account, &[device]);
        self.publish_prekeys(account, device, 1);
    }

    /// `request` from `client` at the source prefix 7, answered by the service.
    pub fn handle(&self, client: &PeerId, request: &Request) -> Response {
        self.handle_from(client, Some(SourcePrefix::V4(7)), request)
    }

    /// `request` from `client` at `source`, answered by the service.
    pub fn handle_from(
        &self,
        client: &PeerId,
        source: Option<SourcePrefix>,
        request: &Request,
    ) -> Response {
        self.mailbox.handle(
            Peers {
                local: &self.peer,
                remote: client,
                source: source.map(SourceKeys::single_level),
                replica_treatment: false,
            },
            request,
        )
    }

    /// Runs the node on loopback TCP and waits until it listens.
    pub async fn serve(self) -> ServedIntro {
        let (directory, mailbox) = (self.directory.service(), self.mailbox.clone());
        self.serve_only(|node| {
            node.serving_directory(directory)
                .serving_mailbox_v1(mailbox)
        })
        .await
    }

    /// Like [`IntroNode::serve`] with the protocols that `protocols` turns on.
    pub async fn serve_only(mut self, protocols: impl FnOnce(Node) -> Node) -> ServedIntro {
        let mut node = protocols(
            Node::with_identity(&self.config, &self.identity.keypair, &self.identity.own).unwrap(),
        );
        if let Some(networks) = self.networks.take() {
            node = node.serving_networks(networks);
        }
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
        ServedIntro {
            addr,
            node: self,
            _stop: stop,
        }
    }
}

/// A running [`IntroNode`]; dropping it stops the node.
pub struct ServedIntro {
    pub addr: Multiaddr,
    pub node: IntroNode,
    _stop: oneshot::Sender<()>,
}

/// The queue key of a device, from `pigeon-crypto` (not from the node).
pub fn queue_key_of(account: &Account, device: &Device) -> IntroQueueKey {
    intro_queue_key(&account.account_id_bytes(), device.id)
}

pub fn denied() -> Response {
    Response::Error(ErrorCode::Denied)
}

pub fn reserve_request(account: &Account, device_id: u8) -> Request {
    Request::ReserveIntro(ReserveIntro {
        account_id: account.account_id_bytes(),
        device_id,
    })
}

pub fn put_request(account: &Account, device_id: u8, ticket: IntroTicket, fill: u8) -> Request {
    Request::PutIntro(PutIntro {
        account_id: account.account_id_bytes(),
        device_id,
        ticket,
        blob: vec![fill; INTRO_BLOB_BYTES],
    })
}

pub fn read_challenge_request(account: &Account, device: &Device) -> Request {
    Request::Challenge(ChallengeRequest::IntroRead(queue_key_of(account, device)))
}

pub fn read_request(
    account: &Account,
    device_id: u8,
    proof: [u8; 64],
    nonce: ChallengeNonce,
) -> Request {
    Request::ReadIntro(ReadIntro {
        account_id: account.account_id_bytes(),
        device_id,
        auth_proof: proof,
        challenge_nonce: nonce,
    })
}

/// A moment the clock can be moved by: one day.
pub const DAY: Duration = Duration::from_hours(24);
