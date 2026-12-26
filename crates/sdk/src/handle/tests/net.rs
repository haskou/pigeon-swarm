// SPDX-License-Identifier: AGPL-3.0-only
//! The connector of the handle tests: it opens connections that answer at once, count what they
//! are asked, remember the thread they run on, and wait at a gate a test closes. Only the
//! transport is a double; the profile and its keys are the real ones.

use std::{
    future::Future,
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread::ThreadId,
};

use pigeon_crypto::{
    identity_records::device_list::RemoteDevice,
    mailbox_key::MailboxKey,
    mailbox_registration::MailboxRegistration,
    mailbox_write_proof::{BlobDigest, PutSigner},
};
use pigeon_proto::{
    mailbox_id::MailboxId,
    mailbox_v1::{ErrorCode, IntroBlobNames, MailboxBlobDigests},
};
use tokio::sync::watch;

use super::{
    held_linking::HeldLinking,
    names_node::{Directory, Names},
};

use crate::{
    error::{IntroSendError, TransportError},
    linking::{ListNode, test_support::ScriptedConnector},
    port::{
        AccessList, AccessSigner, DirectoryConnector, IntroNode, IntroSigner, LinkingConnector,
        NodeConnector, OutboundNode, OwnIntroQueue, OwnMailboxNode, PutPermit, SendPermit,
    },
    test_support::read_limit::ReadLimit,
};

/// A gate that starts closed: [`Gate::pass`] waits until [`Gate::open`].
pub(super) struct Gate(watch::Sender<bool>);

impl Gate {
    pub(super) fn closed() -> Self {
        Self(watch::channel(false).0)
    }

    /// Lets every waiter and every later caller through.
    pub(super) fn open(&self) {
        self.0.send_replace(true);
    }

    pub(super) async fn pass(&self) {
        let _ = self.0.subscribe().wait_for(|open| *open).await;
    }
}

/// Opens a gate when it goes out of scope: a test that failed before the owner thread was let go
/// ends with its message, not at the limit of the wait for that thread.
pub(super) struct OpensAtTheEnd<'gate>(pub(super) &'gate Gate);

impl Drop for OpensAtTheEnd<'_> {
    fn drop(&mut self) {
        self.0.open();
    }
}

/// What a dial does with the name lookup it starts.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum LookupUse {
    /// The dial waits for the lookup.
    Awaited,
    /// The dial fails at once and leaves the lookup behind.
    LeftBehind,
}

/// A name lookup that blocks a thread of the blocking pool until the test ends it, as the resolver
/// of the operating system does: nothing on the runtime can cancel it.
pub(super) struct Lookup {
    used: LookupUse,
    open: Mutex<bool>,
    opened: Condvar,
    started: AtomicBool,
    ended: AtomicBool,
}

impl Lookup {
    pub(super) fn new(used: LookupUse) -> Arc<Self> {
        Arc::new(Self {
            used,
            open: Mutex::new(false),
            opened: Condvar::new(),
            started: AtomicBool::new(false),
            ended: AtomicBool::new(false),
        })
    }

    /// Lets the lookup end.
    pub(super) fn open(&self) {
        *self.open.lock().unwrap() = true;
        self.opened.notify_all();
    }

    pub(super) fn has_started(&self) -> bool {
        self.started.load(Ordering::SeqCst)
    }

    pub(super) fn has_ended(&self) -> bool {
        self.ended.load(Ordering::SeqCst)
    }

    fn block(&self) {
        self.started.store(true, Ordering::SeqCst);
        let open = self.open.lock().unwrap();
        drop(self.opened.wait_while(open, |open| !*open).unwrap());
        self.ended.store(true, Ordering::SeqCst);
    }

    /// Runs the lookup of one dial.
    async fn of_a_dial(self: Arc<Self>) -> Result<(), TransportError> {
        let used = self.used;
        let looking = tokio::task::spawn_blocking(move || self.block());
        if used == LookupUse::LeftBehind {
            return Err(TransportError::TimedOut);
        }
        looking.await.map_err(TransportError::connect)
    }
}

/// Code of a test that the double runs once while it answers.
type Hook = Box<dyn FnOnce() + Send>;

/// What the connections do and what they were asked, shared by the test and the connector.
pub(super) struct Script {
    /// Ends the test when a poll never answers.
    limit: ReadLimit,
    /// `connect_own` calls, which `publish_inbox` makes first.
    pub(super) own_connects: AtomicUsize,
    /// `fetch` calls of the own mailbox.
    pub(super) fetches: AtomicUsize,
    /// `connect_directory` calls.
    pub(super) directory_connects: AtomicUsize,
    /// `connect_linking` calls, whether a node was served or not.
    pub(super) linking_connects: AtomicUsize,
    /// `connect_directory` calls that went through [`Script::directory_gate`].
    pub(super) directory_passed: AtomicUsize,
    /// The digests the own mailbox was asked to confirm, in order.
    pub(super) confirmed: Mutex<Vec<[u8; 32]>>,
    /// `connect_outbound` calls.
    pub(super) outbound_connects: AtomicUsize,
    /// A connect waits at this gate when [`Script::hold_connects`] was called.
    pub(super) connect_gate: Gate,
    /// A fetch waits at this gate when [`Script::hold_fetches`] was called.
    pub(super) fetch_gate: Gate,
    /// A directory connect waits at this gate when [`Script::hold_directory`] was called.
    pub(super) directory_gate: Gate,
    holds_directory: AtomicBool,
    /// Reservations for the send of a linking.
    pub(super) linking_reserves: AtomicUsize,
    /// Such a reservation waits at this gate when [`Script::hold_linking`] was called.
    pub(super) linking_gate: Gate,
    holds_linking: AtomicBool,
    /// The blobs the own mailbox serves until a confirm names them.
    served_blobs: Mutex<Vec<Vec<u8>>>,
    holds_connects: AtomicBool,
    holds_fetches: AtomicBool,
    keeps_reads: AtomicBool,
    panics_on_connect: AtomicBool,
    fails_mailbox_reads: AtomicBool,
    fails_intro_reads: AtomicBool,
    /// The class and the address of every `connect_own`, `connect_outbound` and `connect_directory`.
    dialled: Mutex<Vec<(&'static str, String)>>,
    /// The threads that ran a connect or a fetch.
    pub(super) threads: Mutex<Vec<ThreadId>>,
    /// The threads the connector was dropped on.
    pub(super) dropped_on: Mutex<Vec<ThreadId>>,
    /// The `DeviceList` a directory connection serves; none refuses the connection.
    served_list: Mutex<Option<Vec<u8>>>,
    /// The answer to the proof of the account; `None`: nobody answers.
    pub(super) access_list: Mutex<Option<AccessList>>,
    /// The node the linking connections reach; none refuses them.
    linking_node: Mutex<Option<ScriptedConnector>>,
    /// The username node of [`Script::serve_names`].
    pub(super) names: Arc<Names>,
    serves_names: AtomicBool,
    /// The name lookup every directory dial starts, if any.
    lookup: Mutex<Option<Arc<Lookup>>>,
    /// Runs inside the next dial of the directory or of the own mailbox, which then answers at once.
    at_the_next_dial: Mutex<Option<Hook>>,
}

impl Script {
    pub(super) fn new() -> Arc<Self> {
        Arc::new(Self {
            limit: ReadLimit::default(),
            own_connects: AtomicUsize::new(0),
            fetches: AtomicUsize::new(0),
            directory_connects: AtomicUsize::new(0),
            linking_connects: AtomicUsize::new(0),
            directory_passed: AtomicUsize::new(0),
            confirmed: Mutex::new(Vec::new()),
            outbound_connects: AtomicUsize::new(0),
            connect_gate: Gate::closed(),
            fetch_gate: Gate::closed(),
            directory_gate: Gate::closed(),
            holds_directory: AtomicBool::new(false),
            linking_reserves: AtomicUsize::new(0),
            linking_gate: Gate::closed(),
            holds_linking: AtomicBool::new(false),
            served_blobs: Mutex::new(Vec::new()),
            holds_connects: AtomicBool::new(false),
            holds_fetches: AtomicBool::new(false),
            keeps_reads: AtomicBool::new(false),
            panics_on_connect: AtomicBool::new(false),
            fails_mailbox_reads: AtomicBool::new(false),
            fails_intro_reads: AtomicBool::new(false),
            dialled: Mutex::new(Vec::new()),
            threads: Mutex::new(Vec::new()),
            dropped_on: Mutex::new(Vec::new()),
            served_list: Mutex::new(None),
            access_list: Mutex::new(None),
            linking_node: Mutex::new(None),
            names: Arc::new(Names::default()),
            serves_names: AtomicBool::new(false),
            lookup: Mutex::new(None),
            at_the_next_dial: Mutex::new(None),
        })
    }

    /// Every directory dial starts `lookup` from now on.
    pub(super) fn look_up_with(&self, lookup: &Arc<Lookup>) {
        *self.lookup.lock().unwrap() = Some(Arc::clone(lookup));
    }

    /// The next dial of the directory or of the own mailbox runs `hook` and then answers at once,
    /// so what the hook does comes between two requests of one poll of the owner thread.
    pub(super) fn at_the_next_dial(&self, hook: impl FnOnce() + Send + 'static) {
        *self.at_the_next_dial.lock().unwrap() = Some(Box::new(hook));
    }

    fn run_the_hook(&self) {
        let hook = self.at_the_next_dial.lock().unwrap().take();
        if let Some(hook) = hook {
            hook();
        }
    }

    /// Every connect to the own mailbox waits at [`Script::connect_gate`].
    pub(super) fn hold_connects(&self) {
        self.holds_connects.store(true, Ordering::SeqCst);
    }

    /// Every fetch of the own mailbox waits at [`Script::fetch_gate`].
    pub(super) fn hold_fetches(&self) {
        self.holds_fetches.store(true, Ordering::SeqCst);
    }

    /// As [`Script::hold_fetches`], and the connection keeps a read whose call was dropped, as the
    /// real one does: the next call that may go on with it asks for no other.
    pub(super) fn keep_reads_out(&self) {
        self.keeps_reads.store(true, Ordering::SeqCst);
        self.hold_fetches();
    }

    /// Every directory connect waits at [`Script::directory_gate`].
    pub(super) fn hold_directory(&self) {
        self.holds_directory.store(true, Ordering::SeqCst);
    }

    /// Every reservation of a linking send waits at [`Script::linking_gate`].
    pub(super) fn hold_linking(&self) {
        self.holds_linking.store(true, Ordering::SeqCst);
    }

    pub(super) async fn pass_the_linking_gate(&self) {
        if self.holds_linking.load(Ordering::SeqCst) {
            self.linking_gate.pass().await;
        }
    }

    /// The own mailbox serves `blob` until a confirm names its digest.
    pub(super) fn serve_blob(&self, blob: Vec<u8>) {
        self.served_blobs.lock().unwrap().push(blob);
    }

    /// The next connect to the own mailbox panics, and so does one that waits at the gate once it
    /// is let through.
    pub(super) fn panic_on_connect(&self) {
        self.panics_on_connect.store(true, Ordering::SeqCst);
    }

    /// Every read of the own mailbox fails with a timeout.
    pub(super) fn fail_mailbox_reads(&self) {
        self.fails_mailbox_reads.store(true, Ordering::SeqCst);
    }

    /// Every read of the own intro queue fails with a timeout.
    pub(super) fn fail_intro_reads(&self) {
        self.fails_intro_reads.store(true, Ordering::SeqCst);
    }

    /// Directory connections serve `list` to every request.
    pub(super) fn serve_list(&self, list: Vec<u8>) {
        *self.served_list.lock().unwrap() = Some(list);
    }

    /// Directory connections reach the username node [`Script::names`], which keeps the handle
    /// records it is sent and serves the identity records it is given.
    pub(super) fn serve_names(&self) {
        self.serves_names.store(true, Ordering::SeqCst);
    }

    /// Directory connections are refused until [`Script::serve_list`] or [`Script::serve_names`]
    /// serves one again.
    pub(super) fn refuse_directory(&self) {
        self.serves_names.store(false, Ordering::SeqCst);
        *self.served_list.lock().unwrap() = None;
    }

    /// Linking connections reach `node`, which keeps what the existing device puts.
    pub(super) fn serve_linking(&self, node: ScriptedConnector) {
        *self.linking_node.lock().unwrap() = Some(node);
    }

    pub(super) fn count(counter: &AtomicUsize) -> usize {
        counter.load(Ordering::SeqCst)
    }

    /// The addresses dialled for `class` (`"own"`, `"outbound"` or `"directory"`), in order.
    pub(super) fn dialled_at(&self, class: &str) -> Vec<String> {
        self.dialled
            .lock()
            .unwrap()
            .iter()
            .filter(|(dialled, _)| *dialled == class)
            .map(|(_, address)| address.clone())
            .collect()
    }

    fn note_dial(&self, class: &'static str, address: &str) {
        self.dialled
            .lock()
            .unwrap()
            .push((class, address.to_owned()));
    }

    fn note_thread(&self) {
        self.threads
            .lock()
            .unwrap()
            .push(std::thread::current().id());
    }
}

/// The connector. It records the thread it is dropped on.
pub(super) struct Net(pub(super) Arc<Script>);

impl Drop for Net {
    fn drop(&mut self) {
        self.0
            .dropped_on
            .lock()
            .unwrap()
            .push(std::thread::current().id());
    }
}

/// A class U connection of [`Net`] and the address it was opened to.
pub(super) struct Own {
    script: Arc<Script>,
    address: String,
    /// A read of an earlier call is still out.
    read_is_out: bool,
}

impl Own {
    /// The answer to the read that is out.
    async fn answer(&mut self) -> Result<Vec<Vec<u8>>, TransportError> {
        self.script.limit.restart();
        if self.script.holds_fetches.load(Ordering::SeqCst) {
            self.script.fetch_gate.pass().await;
        }
        self.read_is_out = false;
        if self.script.fails_mailbox_reads.load(Ordering::SeqCst) {
            return Err(TransportError::TimedOut);
        }
        Ok(self.script.served_blobs.lock().unwrap().clone())
    }
}

impl OwnMailboxNode for Own {
    fn register(
        &mut self,
        _record: &MailboxRegistration,
        _permit: SendPermit<'_>,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        std::future::ready(Ok(()))
    }

    fn node_peer_id(&self) -> Option<Vec<u8>> {
        crate::scripted::peer_id_at(&self.address)
    }

    async fn fetch(&mut self, _mailbox_key: &MailboxKey) -> Result<Vec<Vec<u8>>, TransportError> {
        self.script.note_thread();
        self.script.fetches.fetch_add(1, Ordering::SeqCst);
        self.read_is_out = true;
        self.answer().await
    }

    async fn fetch_on(&mut self, mailbox_key: &MailboxKey) -> Result<Vec<Vec<u8>>, TransportError> {
        if self.read_is_out && self.script.keeps_reads.load(Ordering::SeqCst) {
            return self.answer().await;
        }
        self.fetch(mailbox_key).await
    }

    fn confirm(
        &mut self,
        _mailbox_key: &MailboxKey,
        _confirm_ts_ms: u64,
        digests: &MailboxBlobDigests,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        let named: Vec<[u8; 32]> = digests
            .as_slice()
            .iter()
            .map(|digest| *digest.as_bytes())
            .collect();
        self.script.confirmed.lock().unwrap().extend(&named);
        self.script
            .served_blobs
            .lock()
            .unwrap()
            .retain(|blob| !named.contains(BlobDigest::of(blob).as_bytes()));
        std::future::ready(Ok(()))
    }
}

/// A class N connection of [`Net`]: nothing can be put, the intro queue is empty.
pub(super) struct Quiet(Arc<Script>);

impl OutboundNode for Quiet {
    fn put(
        &mut self,
        _mailbox: &MailboxId,
        _blob: Vec<u8>,
        _write_key: &dyn PutSigner,
        _timestamp_ms: u64,
        _permit: PutPermit<'_>,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        std::future::ready(Err(TransportError::TimedOut))
    }
}

impl IntroNode for Quiet {
    fn send_intro(
        &mut self,
        _device: &RemoteDevice,
        _blob: Vec<u8>,
        _permit: SendPermit<'_>,
    ) -> impl Future<Output = Result<(), IntroSendError>> + Send {
        std::future::ready(Err(IntroSendError::TicketRefused))
    }

    fn read_own_intro(
        &mut self,
        _own: &OwnIntroQueue,
        _signer: IntroSigner<'_>,
    ) -> impl Future<Output = Result<Vec<Vec<u8>>, TransportError>> + Send {
        std::future::ready(if self.0.fails_intro_reads.load(Ordering::SeqCst) {
            Err(TransportError::TimedOut)
        } else {
            Ok(Vec::new())
        })
    }

    fn confirm_own_intro(
        &mut self,
        _own: &OwnIntroQueue,
        _names: &IntroBlobNames,
        _signer: IntroSigner<'_>,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        std::future::ready(Ok(()))
    }
}

impl NodeConnector for Net {
    type Own = Own;
    type Outbound = Quiet;

    async fn connect_own(
        &self,
        _network: &crate::NetworkId,
        address: &str,
    ) -> Result<Own, TransportError> {
        self.0.note_dial("own", address);
        self.0.note_thread();
        self.0.own_connects.fetch_add(1, Ordering::SeqCst);
        if self.0.holds_connects.load(Ordering::SeqCst) {
            self.0.connect_gate.pass().await;
        }
        assert!(
            !self.0.panics_on_connect.load(Ordering::SeqCst),
            "the connector panics on purpose"
        );
        self.0.run_the_hook();
        Ok(Own {
            script: Arc::clone(&self.0),
            address: address.to_owned(),
            read_is_out: false,
        })
    }

    fn connect_outbound(
        &self,
        _entry: crate::port::NetworkEntry<'_>,
        address: &str,
    ) -> impl Future<Output = Result<Quiet, TransportError>> + Send {
        self.0.note_dial("outbound", address);
        self.0.outbound_connects.fetch_add(1, Ordering::SeqCst);
        std::future::ready(Ok(Quiet(Arc::clone(&self.0))))
    }
}

impl DirectoryConnector for Net {
    type Node = Directory;

    async fn connect_directory(
        &self,
        _entry: crate::port::NetworkEntry<'_>,
        address: &str,
    ) -> Result<Directory, TransportError> {
        self.0.note_dial("directory", address);
        self.0.directory_connects.fetch_add(1, Ordering::SeqCst);
        if self.0.holds_directory.load(Ordering::SeqCst) {
            self.0.directory_gate.pass().await;
        }
        let lookup = self.0.lookup.lock().unwrap().clone();
        if let Some(lookup) = lookup {
            lookup.of_a_dial().await?;
        }
        self.0.run_the_hook();
        self.0.directory_passed.fetch_add(1, Ordering::SeqCst);
        if self.0.serves_names.load(Ordering::SeqCst) {
            return Ok(Directory::Names(Arc::clone(&self.0.names)));
        }
        let served = self.0.served_list.lock().unwrap().clone();
        match served {
            Some(list) => Ok(Directory::List(ListNode::serving(list))),
            None => Err(TransportError::TimedOut),
        }
    }

    fn networks_of_account(
        &self,
        _signer: AccessSigner<'_>,
        address: &str,
    ) -> impl Future<Output = Result<AccessList, TransportError>> + Send {
        self.0.note_dial("access", address);
        let answer = self.0.access_list.lock().unwrap().clone();
        std::future::ready(answer.ok_or(TransportError::TimedOut))
    }
}

/// Linking connections reach the node a test served, or are refused.
impl LinkingConnector for Net {
    type Node = HeldLinking;

    fn connect_linking(
        &self,
        network: &crate::NetworkId,
        address: &str,
    ) -> impl Future<Output = Result<HeldLinking, TransportError>> + Send {
        self.0.linking_connects.fetch_add(1, Ordering::SeqCst);
        let node = self
            .0
            .linking_node
            .lock()
            .unwrap()
            .as_ref()
            .map(ScriptedConnector::sibling);
        let (address, script) = (address.to_owned(), Arc::clone(&self.0));
        async move {
            match node {
                Some(node) => {
                    let node = node.connect_linking(network, &address).await?;
                    Ok(HeldLinking { node, script })
                }
                None => Err(TransportError::Rejected(ErrorCode::Denied)),
            }
        }
    }
}
