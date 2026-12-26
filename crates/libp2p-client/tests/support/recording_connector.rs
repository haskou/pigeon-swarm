// SPDX-License-Identifier: AGPL-3.0-only
//! The real libp2p connector with a log: every connection it opens and every
//! request that matters on it is recorded with the address it went to, so a test
//! shows which node saw what and on which class of connection (ADR 0021 section
//! 2.13; spec section 4.5.12). It sends everything to the real node. Optionally
//! it refuses intro tickets, as a node that serves no such device does (ADR 0021
//! section 2.7), to show what a send does when no card node takes a device, or
//! keeps puts and intro blobs back. It is a facade over the fault wrapper: the
//! log is the call log of its plan, and each switch is a rule of that plan.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions.
#![allow(clippy::unwrap_used, clippy::expect_used, dead_code)]

use std::sync::{Arc, Mutex, MutexGuard};

use super::faulty::{Connection, FaultPlan, Faulty, Op, Rule};
use pigeon_crypto::{device::DeviceId, identity_records::device_list::RemoteDevice};
use pigeon_libp2p_client::{
    Libp2pConnector,
    libp2p_node::{ClassN, ClassU, Libp2pNode},
};
use pigeon_proto::{directory::RecordKind, mailbox_id::MailboxId};
use pigeon_sdk::{
    error::TransportError,
    port::{DirectoryConnector, NodeConnector},
};

/// One thing a node was asked, with the address of the node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    /// The node address the connection was opened to.
    pub address: String,
    /// What happened: `connect_own`, `connect_outbound`, `connect_directory`,
    /// `register`, `fetch`, `confirm` (class U), `put`, `send_intro`,
    /// `read_intro`, `confirm_intro` (class N), `fetch_record`, `fetch_bundle`
    /// and `directory_other` (directory).
    pub what: &'static str,
}

/// A class U connection that records its requests.
pub type RecordingOwn = Faulty<Libp2pNode<ClassU>>;

/// A class N connection that records its requests.
pub type RecordingOutbound = Faulty<Libp2pNode<ClassN>>;

/// A directory connection that records its requests.
pub type RecordingDirectory = Faulty<<Libp2pConnector as DirectoryConnector>::Node>;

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
    /// Keep every blob back and answer it as stored.
    Hold,
    /// Pass every one to the node and lose its answer.
    LoseAnswers,
}

/// The switches of a [`Recording`]; each one is a rule of its plan.
#[derive(Default)]
struct Controls {
    intros: IntroPolicy,
    holding_puts: bool,
    failing_puts: bool,
    failing_device_lists: bool,
    /// The hooks, each run at one kind of connection.
    hooks: Vec<Rule>,
}

impl Controls {
    fn rules(&self) -> Vec<Rule> {
        let mut rules = self.hooks.clone();
        let intro = Rule::on(Op::SendIntro);
        match self.intros {
            IntroPolicy::Pass => {}
            IntroPolicy::RefuseAll => rules.push(intro.refuses_ticket()),
            IntroPolicy::RefuseDevice(device) => rules.push(intro.to(device).refuses_ticket()),
            IntroPolicy::Hold => rules.push(intro.holds()),
            IntroPolicy::LoseAnswers => rules.push(intro.lose()),
        }
        if self.holding_puts {
            rules.push(Rule::on(Op::Put).holds());
        }
        if self.failing_puts {
            rules.push(Rule::on(Op::Put).fails(TransportError::TimedOut));
        }
        if self.failing_device_lists {
            let fetch = Rule::on(Op::FetchRecord(RecordKind::DeviceList));
            rules.push(fetch.fails(TransportError::TimedOut));
        }
        rules
    }
}

/// The name of an operation in an [`Event`].
fn what(op: Option<Op>) -> &'static str {
    match op {
        Some(Op::Connect(Connection::Own)) => "connect_own",
        Some(Op::Connect(Connection::Outbound)) => "connect_outbound",
        Some(Op::Connect(Connection::Directory)) => "connect_directory",
        Some(Op::Register) => "register",
        Some(Op::Fetch) => "fetch",
        Some(Op::Confirm) => "confirm",
        Some(Op::Put) => "put",
        Some(Op::SendIntro) => "send_intro",
        Some(Op::ReadIntro) => "read_intro",
        Some(Op::ConfirmIntro) => "confirm_intro",
        Some(Op::FetchRecord(_)) => "fetch_record",
        Some(Op::FetchBundle) => "fetch_bundle",
        Some(
            Op::PublishRecord(_)
            | Op::PublishBundle
            | Op::PublishPrekeys
            | Op::PublishHandle
            | Op::LookupHandle
            | Op::SearchHandles,
        )
        | None => "directory_other",
    }
}

/// The libp2p connector with a log of what each node saw. Clones share the
/// log, the intro policy, the held calls and the hooks.
#[derive(Clone)]
pub struct Recording {
    shell: Faulty<Libp2pConnector>,
    controls: Arc<Mutex<Controls>>,
}

impl Default for Recording {
    fn default() -> Self {
        Self::new()
    }
}

impl Recording {
    /// A connector that passes everything to the nodes.
    pub fn new() -> Self {
        Self {
            shell: Faulty::new(super::connector(), FaultPlan::default()),
            controls: Arc::default(),
        }
    }

    /// Changes a switch and gives the plan the rules that follow from them all.
    fn set(&self, change: impl FnOnce(&mut Controls)) {
        let mut controls: MutexGuard<'_, Controls> = self.controls.lock().unwrap();
        change(&mut controls);
        self.shell.plan().set_rules(controls.rules());
    }

    /// From now on every intro ticket is refused, by this connector and its
    /// clones.
    pub fn refuse_every_intro(&self) {
        self.set(|controls| controls.intros = IntroPolicy::RefuseAll);
    }

    /// From now on the intro ticket of `device` is refused, and no other.
    pub fn refuse_intro_for(&self, device: DeviceId) {
        self.set(|controls| controls.intros = IntroPolicy::RefuseDevice(device));
    }

    /// From now on every intro blob is passed to the node again.
    pub fn pass_intros(&self) {
        self.set(|controls| controls.intros = IntroPolicy::Pass);
    }

    /// From now on an intro blob is kept back and answered as stored: the sender
    /// sees a delivery, the node sees nothing. [`Recording::take_held_intros`]
    /// returns what was kept.
    pub fn hold_intros(&self) {
        self.set(|controls| controls.intros = IntroPolicy::Hold);
    }

    /// From now on the node takes an intro blob and its answer is lost: the sender sees a time-out.
    pub fn lose_intro_answers(&self) {
        self.set(|controls| controls.intros = IntroPolicy::LoseAnswers);
    }

    /// The device and blob of every intro kept back since
    /// [`Recording::hold_intros`], oldest first; they are handed over once.
    pub fn take_held_intros(&self) -> Vec<(RemoteDevice, Vec<u8>)> {
        self.shell
            .plan()
            .take_held_intros()
            .into_iter()
            .map(|held| (held.device, held.blob))
            .collect()
    }

    /// From now on a `put` is kept back and answered as stored: the sender sees
    /// a delivery, the node sees nothing. [`Recording::held_puts`] returns what
    /// was kept, so a test can write it itself, in another order.
    pub fn hold_puts(&self) {
        self.set(|controls| controls.holding_puts = true);
    }

    /// From now on every `put` ends in a timeout before it reaches the node: the node the
    /// grant names does not answer.
    pub fn fail_puts(&self) {
        self.set(|controls| controls.failing_puts = true);
    }

    /// From now on a `put` reaches the node again.
    pub fn pass_puts(&self) {
        self.set(|controls| controls.failing_puts = false);
    }

    /// Every fetch of a device list ends in a timeout before it reaches the node while `failing`
    /// is set: a node that withholds the lists.
    pub fn fail_device_lists(&self, failing: bool) {
        self.set(|controls| controls.failing_device_lists = failing);
    }

    /// The mailbox and blob of every put kept back since [`Recording::hold_puts`],
    /// oldest first.
    pub fn held_puts(&self) -> Vec<(MailboxId, Vec<u8>)> {
        self.shell
            .plan()
            .held_puts()
            .into_iter()
            .map(|held| (held.mailbox, held.blob))
            .collect()
    }

    /// Runs `hook` at each dial of `connection`.
    fn on(self, connection: Connection, hook: impl Fn() + Send + Sync + 'static) -> Self {
        let rule = Rule::on(Op::Connect(connection)).runs(Arc::new(hook));
        self.set(|controls| controls.hooks.push(rule));
        self
    }

    /// Runs `hook` before each connection to a directory node.
    #[must_use]
    pub fn on_directory(self, hook: impl Fn() + Send + Sync + 'static) -> Self {
        self.on(Connection::Directory, hook)
    }

    /// Runs `hook` before each connection to the device's own node.
    #[must_use]
    pub fn on_own(self, hook: impl Fn() + Send + Sync + 'static) -> Self {
        self.on(Connection::Own, hook)
    }

    /// Runs `hook` when a dial to an outbound node starts: plays a dial that
    /// took long, as a test that moves a clock there sees it.
    #[must_use]
    pub fn on_outbound(self, hook: impl Fn() + Send + Sync + 'static) -> Self {
        self.on(Connection::Outbound, hook)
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
        self.shell
            .plan()
            .log()
            .into_iter()
            .map(|call| Event {
                what: what(call.op),
                address: call.address,
            })
            .collect()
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
        self.shell.plan().clear_log();
    }
}

impl NodeConnector for Recording {
    type Own = RecordingOwn;
    type Outbound = RecordingOutbound;

    async fn connect_own(
        &self,
        network: &pigeon_sdk::NetworkId,
        address: &str,
    ) -> Result<RecordingOwn, TransportError> {
        self.shell.connect_own(network, address).await
    }

    async fn connect_outbound(
        &self,
        entry: pigeon_sdk::port::NetworkEntry<'_>,
        address: &str,
    ) -> Result<RecordingOutbound, TransportError> {
        self.shell.connect_outbound(entry, address).await
    }
}

impl DirectoryConnector for Recording {
    type Node = RecordingDirectory;

    async fn connect_directory(
        &self,
        entry: pigeon_sdk::port::NetworkEntry<'_>,
        address: &str,
    ) -> Result<RecordingDirectory, TransportError> {
        self.shell.connect_directory(entry, address).await
    }
}
