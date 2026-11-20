// SPDX-License-Identifier: AGPL-3.0-only
//! The real libp2p connector with a log: every connection it opens and every
//! request that matters on it is recorded with the address it went to, so a test
//! shows which node saw what and on which class of connection (ADR 0021 section
//! 2.13; spec section 4.5.12). It sends everything to the real node. Optionally
//! it refuses intro tickets, as a node that serves no such device does (ADR 0021
//! section 2.7), to show what a send does when no card node takes a device.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111).
#![allow(clippy::unwrap_used, clippy::expect_used, dead_code)]

use std::sync::{Arc, Mutex};

use pigeon_crypto::{
    device::DeviceId, identity_records::device_list::RemoteDevice, mailbox_key::MailboxKey,
    mailbox_registration::MailboxRegistration, mailbox_write_proof::PutSigner,
};
use pigeon_net::directory::{DirectoryRequest, DirectoryResponse};
use pigeon_proto::{
    mailbox_id::MailboxId,
    mailbox_v1::{IntroBlobNames, MailboxBlobDigests},
};
use pigeon_sdk::{
    Libp2pConnector,
    error::{IntroSendError, TransportError},
    libp2p_node::{ClassN, ClassU, Libp2pNode},
    port::{
        DirectoryConnector, DirectoryNode, IntroNode, NodeConnector, OutboundNode, OwnIntroQueue,
        OwnMailboxNode, PutPermit, SendPermit, ViaClient,
    },
};

/// One thing a node was asked, with the address of the node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    /// The node address the connection was opened to.
    pub address: String,
    /// What happened: `connect_own`, `connect_outbound`, `connect_directory`,
    /// `register`, `fetch`, `confirm` (class U), `put`, `send_intro`,
    /// `read_intro`, `confirm_intro` (class N), `fetch_record`, `fetch_bundle` and `directory_other`
    /// (directory).
    pub what: &'static str,
}

/// How the connector treats intro blobs.
#[derive(Clone, Copy, Default)]
enum IntroPolicy {
    /// Pass every one to the node.
    #[default]
    Pass,
    /// Refuse the ticket for every device.
    RefuseAll,
    /// Refuse the ticket for this device only.
    RefuseDevice(DeviceId),
}

/// What a test runs at a connection: it moves a clock there, to play a dial
/// that took time, or cancels a linking at that moment.
type Hook = Arc<dyn Fn() + Send + Sync>;

/// The hooks of a [`Recording`], each run at one kind of connection.
#[derive(Clone, Default)]
struct Hooks {
    /// Before a connection to a directory node.
    directory: Option<Hook>,
    /// Before a connection to the device's own node.
    own: Option<Hook>,
    /// After a dial to an outbound node, before the connection is handed back.
    outbound: Option<Hook>,
}

fn run(hook: Option<&Hook>) {
    if let Some(hook) = hook {
        hook();
    }
}

/// The libp2p connector with a log of what each node saw. Clones share the
/// log, the intro policy, the held puts and the hooks.
#[derive(Clone, Default)]
pub struct Recording {
    events: Arc<Mutex<Vec<Event>>>,
    policy: Arc<Mutex<IntroPolicy>>,
    held_puts: Arc<Mutex<HeldPuts>>,
    hooks: Hooks,
}

/// What the connector does with a `put`, and what it kept back.
#[derive(Default)]
struct HeldPuts {
    /// Keep every put back and answer it as stored.
    holding: bool,
    /// The mailbox and blob of each put kept back, in the order they came.
    puts: Vec<(MailboxId, Vec<u8>)>,
}

impl Recording {
    /// A connector that passes everything to the nodes.
    pub fn new() -> Self {
        Self::default()
    }

    /// From now on every intro ticket is refused, by this connector and its
    /// clones.
    pub fn refuse_every_intro(&self) {
        *self.policy.lock().unwrap() = IntroPolicy::RefuseAll;
    }

    /// From now on the intro ticket of `device` is refused, and no other.
    pub fn refuse_intro_for(&self, device: DeviceId) {
        *self.policy.lock().unwrap() = IntroPolicy::RefuseDevice(device);
    }

    /// From now on every intro blob is passed to the node again.
    pub fn pass_intros(&self) {
        *self.policy.lock().unwrap() = IntroPolicy::Pass;
    }

    /// From now on a `put` is kept back and answered as stored: the sender sees
    /// a delivery, the node sees nothing. [`Recording::held_puts`] returns what
    /// was kept, so a test can write it itself, in another order.
    pub fn hold_puts(&self) {
        self.held_puts.lock().unwrap().holding = true;
    }

    /// The mailbox and blob of every put kept back since [`Recording::hold_puts`],
    /// oldest first.
    pub fn held_puts(&self) -> Vec<(MailboxId, Vec<u8>)> {
        self.held_puts.lock().unwrap().puts.clone()
    }

    /// Runs `hook` before each connection to a directory node.
    #[must_use]
    pub fn on_directory(mut self, hook: impl Fn() + Send + Sync + 'static) -> Self {
        self.hooks.directory = Some(Arc::new(hook));
        self
    }

    /// Runs `hook` before each connection to the device's own node.
    #[must_use]
    pub fn on_own(mut self, hook: impl Fn() + Send + Sync + 'static) -> Self {
        self.hooks.own = Some(Arc::new(hook));
        self
    }

    /// Runs `hook` when a dial to an outbound node has ended, before the
    /// connection is handed back: plays a dial that took long.
    #[must_use]
    pub fn on_outbound(mut self, hook: impl Fn() + Send + Sync + 'static) -> Self {
        self.hooks.outbound = Some(Arc::new(hook));
        self
    }

    /// The directory nodes dialled, in order, with repeats.
    pub fn directory_dials(&self) -> Vec<String> {
        self.addresses_with("connect_directory")
    }

    /// The addresses dialled for an outbound `Put`, in order.
    pub fn outbound_dials(&self) -> Vec<String> {
        self.addresses_with("connect_outbound")
    }

    /// How many connections to the device's own node were opened.
    pub fn own_connections(&self) -> usize {
        self.addresses_with("connect_own").len()
    }

    /// Everything recorded so far, in order.
    pub fn events(&self) -> Vec<Event> {
        self.events.lock().unwrap().clone()
    }

    /// What was recorded at `address`, in order.
    pub fn whats_at(&self, address: &str) -> Vec<&'static str> {
        self.events()
            .into_iter()
            .filter(|event| event.address == address)
            .map(|event| event.what)
            .collect()
    }

    /// The addresses that saw `what`, in order, with repeats.
    pub fn addresses_with(&self, what: &str) -> Vec<String> {
        self.events()
            .into_iter()
            .filter(|event| event.what == what)
            .map(|event| event.address)
            .collect()
    }

    /// Forgets everything recorded so far.
    pub fn clear(&self) {
        self.events.lock().unwrap().clear();
    }

    fn note(&self, address: &str, what: &'static str) {
        self.events.lock().unwrap().push(Event {
            address: address.to_owned(),
            what,
        });
    }
}

impl NodeConnector for Recording {
    type Own = RecordingOwn;
    type Outbound = RecordingOutbound;

    async fn connect_own(&self, address: &str) -> Result<RecordingOwn, TransportError> {
        self.note(address, "connect_own");
        run(self.hooks.own.as_ref());
        Ok(RecordingOwn {
            node: Libp2pConnector.connect_own(address).await?,
            address: address.to_owned(),
            log: self.clone(),
        })
    }

    async fn connect_outbound(&self, address: &str) -> Result<RecordingOutbound, TransportError> {
        self.note(address, "connect_outbound");
        let node = Libp2pConnector.connect_outbound(address).await;
        run(self.hooks.outbound.as_ref());
        Ok(RecordingOutbound {
            node: node?,
            address: address.to_owned(),
            log: self.clone(),
        })
    }
}

impl DirectoryConnector for Recording {
    type Node = RecordingDirectory;

    async fn connect_directory(&self, address: &str) -> Result<RecordingDirectory, TransportError> {
        self.note(address, "connect_directory");
        run(self.hooks.directory.as_ref());
        Ok(RecordingDirectory {
            node: Libp2pConnector.connect_directory(address).await?,
            address: address.to_owned(),
            log: self.clone(),
        })
    }
}

/// A class U connection that records its requests.
pub struct RecordingOwn {
    node: Libp2pNode<ClassU>,
    address: String,
    log: Recording,
}

impl OwnMailboxNode for RecordingOwn {
    async fn register(
        &mut self,
        record: &MailboxRegistration,
        permit: SendPermit<'_>,
    ) -> Result<(), TransportError> {
        self.log.note(&self.address, "register");
        self.node.register(record, permit).await
    }

    async fn fetch(&mut self, mailbox_key: &MailboxKey) -> Result<Vec<Vec<u8>>, TransportError> {
        self.log.note(&self.address, "fetch");
        self.node.fetch(mailbox_key).await
    }

    async fn confirm(
        &mut self,
        mailbox_key: &MailboxKey,
        confirm_ts_ms: u64,
        digests: &MailboxBlobDigests,
    ) -> Result<(), TransportError> {
        self.log.note(&self.address, "confirm");
        self.node.confirm(mailbox_key, confirm_ts_ms, digests).await
    }
}

/// A class N connection that records its requests.
pub struct RecordingOutbound {
    node: Libp2pNode<ClassN>,
    address: String,
    log: Recording,
}

impl OutboundNode for RecordingOutbound {
    async fn put(
        &mut self,
        mailbox: &MailboxId,
        blob: Vec<u8>,
        write_key: &dyn PutSigner,
        timestamp_ms: u64,
        permit: PutPermit<'_>,
    ) -> Result<(), TransportError> {
        self.log.note(&self.address, "put");
        {
            let mut held = self.log.held_puts.lock().unwrap();
            if held.holding {
                held.puts.push((*mailbox, blob));
                return Ok(());
            }
        }
        self.node
            .put(mailbox, blob, write_key, timestamp_ms, permit)
            .await
    }
}

impl IntroNode for RecordingOutbound {
    async fn send_intro(
        &mut self,
        device: &RemoteDevice,
        blob: Vec<u8>,
        permit: SendPermit<'_>,
    ) -> Result<(), IntroSendError> {
        self.log.note(&self.address, "send_intro");
        let policy = *self.log.policy.lock().unwrap();
        let refused = match policy {
            IntroPolicy::Pass => false,
            IntroPolicy::RefuseAll => true,
            IntroPolicy::RefuseDevice(refused) => refused == device.device_id(),
        };
        if refused {
            return Err(IntroSendError::TicketRefused);
        }
        self.node.send_intro(device, blob, permit).await
    }

    async fn read_own_intro(
        &mut self,
        own: &OwnIntroQueue<'_>,
        permit: SendPermit<'_>,
    ) -> Result<Vec<Vec<u8>>, TransportError> {
        self.log.note(&self.address, "read_intro");
        self.node.read_own_intro(own, permit).await
    }

    async fn confirm_own_intro(
        &mut self,
        own: &OwnIntroQueue<'_>,
        names: &IntroBlobNames,
        permit: SendPermit<'_>,
    ) -> Result<(), TransportError> {
        self.log.note(&self.address, "confirm_intro");
        self.node.confirm_own_intro(own, names, permit).await
    }
}

/// A directory connection that records its requests.
pub struct RecordingDirectory {
    node: <Libp2pConnector as DirectoryConnector>::Node,
    address: String,
    log: Recording,
}

impl DirectoryNode for RecordingDirectory {
    fn node_peer_id(&self) -> Vec<u8> {
        self.node.node_peer_id()
    }

    async fn request(
        &mut self,
        request: DirectoryRequest,
        via: &ViaClient,
    ) -> Result<DirectoryResponse, TransportError> {
        let what = match &request {
            DirectoryRequest::FetchRecord { .. } => "fetch_record",
            DirectoryRequest::FetchBundle { .. } => "fetch_bundle",
            _ => "directory_other",
        };
        self.log.note(&self.address, what);
        self.node.request(request, via).await
    }
}
