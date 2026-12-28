// SPDX-License-Identifier: AGPL-3.0-only
//! Test doubles of the directory and intro connections, the own-mailbox and
//! outbound connections that never exist (`NoOwn`, `NoOutbound`), and the
//! macros that stub a node a test never asks. They replace the transport only:
//! the records and keys that pass through them are the real ones.

use std::{
    collections::{HashMap, VecDeque},
    future::Future,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

use pigeon_crypto::{
    identity_records::device_list::RemoteDevice, mailbox_key::MailboxKey,
    mailbox_registration::MailboxRegistration, mailbox_write_proof::PutSigner,
};
use pigeon_proto::directory::{DeviceBundle, OneTimePrekey};
use pigeon_proto::directory::{DirectoryRequest, DirectoryResponse, ErrorCode, RecordKind};
use pigeon_proto::{
    mailbox_id::MailboxId,
    mailbox_v1::{IntroBlobNames, MailboxBlobDigests},
};

use crate::{
    directory::DirectoryClient,
    error::{IntroSendError, TransportError},
    linking_code::check_node_address,
    port::{
        DirectoryConnector, DirectoryNode, IntroNode, IntroSigner, OutboundNode, OwnIntroQueue,
        OwnMailboxNode, PutPermit, SendPermit, ViaClient,
    },
    test_support::mesh::kind_key,
};

pub(crate) use crate::test_support::mesh::peer_id_at;

/// A connection that answers from a script and remembers the requests.
pub(crate) struct ScriptedNode {
    pub(crate) answers: VecDeque<DirectoryResponse>,
    pub(crate) requests: Vec<DirectoryRequest>,
    peer_id: Vec<u8>,
}

impl ScriptedNode {
    pub(crate) fn answering(answers: Vec<DirectoryResponse>) -> Self {
        Self {
            answers: answers.into(),
            requests: Vec::new(),
            peer_id: b"scripted node".to_vec(),
        }
    }

    /// The same node, named `peer_id` by its handshake.
    pub(crate) fn named(mut self, peer_id: &[u8]) -> Self {
        self.peer_id = peer_id.to_vec();
        self
    }
}

impl DirectoryNode for ScriptedNode {
    fn node_peer_id(&self) -> Vec<u8> {
        self.peer_id.clone()
    }

    fn request(
        &mut self,
        request: DirectoryRequest,
        _via: &ViaClient,
    ) -> impl Future<Output = Result<DirectoryResponse, TransportError>> + Send {
        self.requests.push(request);
        std::future::ready(
            self.answers
                .pop_front()
                .ok_or(TransportError::UnexpectedResponse),
        )
    }
}

/// A connector that hands out one [`ScriptedNode`], once, and counts the
/// connections made.
pub(crate) struct OneNode {
    node: Mutex<Option<ScriptedNode>>,
    connections: AtomicUsize,
}

impl OneNode {
    pub(crate) fn answering(answers: Vec<DirectoryResponse>) -> Self {
        Self {
            node: Mutex::new(Some(ScriptedNode::answering(answers))),
            connections: AtomicUsize::new(0),
        }
    }

    /// A connector whose node cannot be reached: a connection is counted and
    /// fails.
    pub(crate) fn unreachable() -> Self {
        let node = Self::answering(Vec::new());
        drop(node.node.lock().unwrap().take());
        node
    }

    pub(crate) fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }
}

impl DirectoryConnector for OneNode {
    type Node = ScriptedNode;

    fn connect_directory(
        &self,
        _entry: crate::port::NetworkEntry<'_>,
        _address: &str,
    ) -> impl Future<Output = Result<ScriptedNode, TransportError>> + Send {
        self.connections.fetch_add(1, Ordering::SeqCst);
        let node = self.node.lock().unwrap().take();
        std::future::ready(node.ok_or(TransportError::connect(std::io::Error::other("used"))))
    }
}

/// A directory that accepts what it is given and serves its records back, and
/// remembers every request in order. `FetchBundle` hands out the bundle it was
/// given and removes one one-time prekey of the published batch per call, as a
/// node does (ADR 0014 section 2.7). It checks nothing: the node's checks are
/// proven by the node and by the e2e flow F01.
#[derive(Default)]
pub(crate) struct MemoryDirectory {
    pub(crate) requests: Vec<DirectoryRequest>,
    records: HashMap<u8, Vec<u8>>,
    bundle: Option<DeviceBundle>,
    one_time_prekeys: VecDeque<OneTimePrekey>,
    /// Serve a different record than the one stored (a broken node).
    pub(crate) serve_altered_records: bool,
}

impl DirectoryNode for MemoryDirectory {
    fn node_peer_id(&self) -> Vec<u8> {
        b"memory directory".to_vec()
    }

    fn request(
        &mut self,
        request: DirectoryRequest,
        _via: &ViaClient,
    ) -> impl Future<Output = Result<DirectoryResponse, TransportError>> + Send {
        std::future::ready(Ok(self.answer(request)))
    }
}

impl MemoryDirectory {
    /// What the directory answers to `request`.
    fn answer(&mut self, request: DirectoryRequest) -> DirectoryResponse {
        self.requests.push(request.clone());
        match request {
            DirectoryRequest::PublishRecord { kind, record } => {
                self.records.insert(kind_key(kind), record);
                DirectoryResponse::PublishRecord { version: 1 }
            }
            DirectoryRequest::FetchRecord { kind, .. } => match self.records.get(&kind_key(kind)) {
                Some(record) if self.serve_altered_records => {
                    let mut altered = record.clone();
                    altered.push(0);
                    DirectoryResponse::FetchRecord { record: altered }
                }
                Some(record) => DirectoryResponse::FetchRecord {
                    record: record.clone(),
                },
                None => DirectoryResponse::error(ErrorCode::NotFound),
            },
            DirectoryRequest::PublishBundle(bundle) => {
                self.bundle = Some(*bundle);
                DirectoryResponse::PublishBundle { version: 1 }
            }
            DirectoryRequest::PublishPrekeys(batch) => {
                self.one_time_prekeys.extend(batch.one_time_prekeys.iter());
                DirectoryResponse::PublishPrekeys {
                    stored: u32::try_from(batch.one_time_prekeys.len()).unwrap_or(u32::MAX),
                    rejected: 0,
                }
            }
            DirectoryRequest::FetchBundle { .. } => self.bundle.as_ref().map_or_else(
                || DirectoryResponse::error(ErrorCode::NotFound),
                |bundle| DirectoryResponse::FetchBundle {
                    bundle: Box::new(bundle.clone()),
                    one_time_prekey: self.one_time_prekeys.pop_front(),
                },
            ),
            DirectoryRequest::PublishHandle { .. }
            | DirectoryRequest::LookupHandle { .. }
            | DirectoryRequest::SearchHandles { .. }
            | DirectoryRequest::ProveAccess(_)
            | DirectoryRequest::OpenNetwork { .. }
            | DirectoryRequest::UnreadableOpenNetwork(_)
            | DirectoryRequest::Unreadable(_) => DirectoryResponse::error(ErrorCode::Invalid),
        }
    }
}

/// A directory connection over a [`MemoryDirectory`] that serves `list` as the `DeviceList` of
/// any account.
pub(crate) async fn serving(list: Vec<u8>) -> DirectoryClient<MemoryDirectory> {
    let mut directory = DirectoryClient::new(MemoryDirectory::default());
    directory
        .publish_record_proto(RecordKind::DeviceList, list, SendPermit::for_test())
        .await
        .unwrap();
    directory
}

/// A directory connection that serves one record to every request.
///
/// Stays a hand double: it answers one record to every request, whatever
/// account and kind it names, so a test needs not know which account the code
/// under test asks for; `Mesh` serves per account and kind.
pub(crate) struct ServesRecord(pub(crate) Vec<u8>);

impl DirectoryNode for ServesRecord {
    fn node_peer_id(&self) -> Vec<u8> {
        Vec::new()
    }

    fn request(
        &mut self,
        _request: DirectoryRequest,
        _via: &ViaClient,
    ) -> impl Future<Output = Result<DirectoryResponse, TransportError>> + Send {
        std::future::ready(Ok(DirectoryResponse::FetchRecord {
            record: self.0.clone(),
        }))
    }
}

/// A directory connector whose every connection is a [`ServesRecord`] of the
/// one record it holds.
///
/// Stays a hand double: the connector of [`ServesRecord`], for the same reason.
pub(crate) struct ServesRecordNodes(pub(crate) Vec<u8>);

impl DirectoryConnector for ServesRecordNodes {
    type Node = ServesRecord;

    fn connect_directory(
        &self,
        _entry: crate::port::NetworkEntry<'_>,
        _address: &str,
    ) -> impl Future<Output = Result<ServesRecord, TransportError>> + Send {
        std::future::ready(Ok(ServesRecord(self.0.clone())))
    }
}

/// What one connection of [`ScriptedDirectories`] does.
#[derive(Clone, Copy)]
pub(crate) enum Dial {
    /// A fresh in-memory directory that proves the peer id of the address.
    Proves,
    /// A fresh in-memory directory that proves another peer id than the
    /// address names.
    ProvesAnother,
    /// No node answers: the connection times out.
    TimesOut,
}

/// The peer id that [`Dial::ProvesAnother`] proves.
const ANOTHER_PEER_ID: &[u8] = b"another node";

/// A fresh in-memory directory that proves `peer_id`, counts its requests in a
/// counter that its connector shares and counts itself out of the connections
/// that are open when it is dropped.
pub(crate) struct ProvingDirectory {
    pub(crate) inner: MemoryDirectory,
    peer_id: Vec<u8>,
    requests: Arc<AtomicUsize>,
    open: Arc<AtomicUsize>,
}

impl ProvingDirectory {
    /// A directory that proves `peer_id`, with counters of its own.
    pub(crate) fn proving(peer_id: Vec<u8>) -> Self {
        Self::counted(peer_id, Arc::default(), Arc::default())
    }

    fn counted(peer_id: Vec<u8>, requests: Arc<AtomicUsize>, open: Arc<AtomicUsize>) -> Self {
        open.fetch_add(1, Ordering::SeqCst);
        Self {
            inner: MemoryDirectory::default(),
            peer_id,
            requests,
            open,
        }
    }
}

impl Drop for ProvingDirectory {
    fn drop(&mut self) {
        self.open.fetch_sub(1, Ordering::SeqCst);
    }
}

impl DirectoryNode for ProvingDirectory {
    fn node_peer_id(&self) -> Vec<u8> {
        self.peer_id.clone()
    }

    fn request(
        &mut self,
        request: DirectoryRequest,
        via: &ViaClient,
    ) -> impl Future<Output = Result<DirectoryResponse, TransportError>> + Send {
        self.requests.fetch_add(1, Ordering::SeqCst);
        self.inner.request(request, via)
    }
}

/// A directory connector whose connections follow a script of [`Dial`]s: the
/// n-th connection does the n-th entry and every later one the last.
///
/// It counts the connections made, the requests its nodes were asked and the
/// nodes still open, and may report to an observer at each connection.
pub(crate) struct ScriptedDirectories {
    script: &'static [Dial],
    connections: AtomicUsize,
    requests: Arc<AtomicUsize>,
    open: Arc<AtomicUsize>,
    observer: Option<Box<dyn Fn(usize) + Send + Sync>>,
}

impl ScriptedDirectories {
    /// A connector that follows `script`, which holds at least one entry.
    pub(crate) fn new(script: &'static [Dial]) -> Self {
        assert!(!script.is_empty(), "a script needs an entry");
        Self {
            script,
            connections: AtomicUsize::new(0),
            requests: Arc::default(),
            open: Arc::default(),
            observer: None,
        }
    }

    /// A connector whose every connection proves the peer id of its address.
    pub(crate) fn honest() -> Self {
        Self::new(&[Dial::Proves])
    }

    /// The same connector that calls `observer` with the number of nodes still
    /// open at every connection, before the connection is made.
    pub(crate) fn observed_by(mut self, observer: impl Fn(usize) + Send + Sync + 'static) -> Self {
        self.observer = Some(Box::new(observer));
        self
    }

    /// How many connections were tried.
    pub(crate) fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }

    /// How many requests the nodes of this connector were asked.
    pub(crate) fn requests(&self) -> usize {
        self.requests.load(Ordering::SeqCst)
    }

    /// How many nodes of this connector are not dropped yet.
    pub(crate) fn open_connections(&self) -> usize {
        self.open.load(Ordering::SeqCst)
    }
}

impl DirectoryConnector for ScriptedDirectories {
    type Node = ProvingDirectory;

    fn connect_directory(
        &self,
        _entry: crate::port::NetworkEntry<'_>,
        address: &str,
    ) -> impl Future<Output = Result<ProvingDirectory, TransportError>> + Send {
        if let Some(observer) = &self.observer {
            observer(self.open_connections());
        }
        let attempt = self.connections.fetch_add(1, Ordering::SeqCst);
        let dial = self.script[attempt.min(self.script.len() - 1)];
        let peer_id = match dial {
            Dial::TimesOut => return std::future::ready(Err(TransportError::TimedOut)),
            Dial::ProvesAnother => ANOTHER_PEER_ID.to_vec(),
            Dial::Proves => {
                let (_, peer_id) = check_node_address(address).expect("a node address");
                peer_id.to_bytes()
            }
        };
        std::future::ready(Ok(ProvingDirectory::counted(
            peer_id,
            Arc::clone(&self.requests),
            Arc::clone(&self.open),
        )))
    }
}

/// A directory connection of a unit test that never answers.
pub(crate) struct NoDirectoryNode;

impl DirectoryNode for NoDirectoryNode {
    fn node_peer_id(&self) -> Vec<u8> {
        Vec::new()
    }

    fn request(
        &mut self,
        _request: DirectoryRequest,
        _via: &ViaClient,
    ) -> impl Future<Output = Result<DirectoryResponse, TransportError>> + Send {
        std::future::ready(Err(TransportError::TimedOut))
    }
}

/// `impl DirectoryConnector for $connector` with a node that never answers, for
/// a unit-test connector that has no directory.
macro_rules! impl_no_directory {
    ($connector:ty) => {
        impl $crate::port::DirectoryConnector for $connector {
            type Node = $crate::scripted::NoDirectoryNode;

            fn connect_directory(
                &self,
                _entry: crate::port::NetworkEntry<'_>,
                _address: &str,
            ) -> impl std::future::Future<
                Output = Result<$crate::scripted::NoDirectoryNode, $crate::error::TransportError>,
            > + Send {
                std::future::ready(Ok($crate::scripted::NoDirectoryNode))
            }
        }
    };
}

pub(crate) use impl_no_directory;

/// `impl IntroNode for $node` for a unit-test double that has no intro queue:
/// a read finds it empty and a send is refused a ticket.
macro_rules! impl_no_intro_queue {
    ($node:ty) => {
        impl $crate::port::IntroNode for $node {
            fn send_intro(
                &mut self,
                _device: &pigeon_crypto::identity_records::device_list::RemoteDevice,
                _blob: Vec<u8>,
                _permit: $crate::port::SendPermit<'_>,
            ) -> impl std::future::Future<Output = Result<(), $crate::error::IntroSendError>> + Send
            {
                std::future::ready(Err($crate::error::IntroSendError::TicketRefused))
            }

            fn read_own_intro(
                &mut self,
                _own: &$crate::port::OwnIntroQueue,
                _signer: $crate::port::IntroSigner<'_>,
            ) -> impl std::future::Future<
                Output = Result<Vec<Vec<u8>>, $crate::error::TransportError>,
            > + Send {
                std::future::ready(Ok(Vec::new()))
            }

            fn confirm_own_intro(
                &mut self,
                _own: &$crate::port::OwnIntroQueue,
                _names: &pigeon_proto::mailbox_v1::IntroBlobNames,
                _signer: $crate::port::IntroSigner<'_>,
            ) -> impl std::future::Future<Output = Result<(), $crate::error::TransportError>> + Send
            {
                std::future::ready(Ok(()))
            }
        }
    };
}

pub(crate) use impl_no_intro_queue;

/// A class N node that serves `blobs` from the own intro queue and refuses
/// every send a ticket.
pub(crate) struct ServedIntro(pub(crate) Vec<Vec<u8>>);

impl IntroNode for ServedIntro {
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
        std::future::ready(Ok(self.0.clone()))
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

/// A class N node that answers every read and confirm of the own intro queue
/// with `error` and refuses every send a ticket.
pub(crate) struct RefusingIntro(pub(crate) TransportError);

impl IntroNode for RefusingIntro {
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
        std::future::ready(Err(self.0.clone()))
    }

    fn confirm_own_intro(
        &mut self,
        _own: &OwnIntroQueue,
        _names: &IntroBlobNames,
        _signer: IntroSigner<'_>,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        std::future::ready(Err(self.0.clone()))
    }
}

/// A class U connection that never exists: every call times out.
#[derive(Debug, Clone)]
pub(crate) struct NoOwn;

impl OwnMailboxNode for NoOwn {
    fn register(
        &mut self,
        _record: &MailboxRegistration,
        _permit: SendPermit<'_>,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        std::future::ready(Err(TransportError::TimedOut))
    }

    fn node_peer_id(&self) -> Option<Vec<u8>> {
        None
    }

    fn fetch(
        &mut self,
        _mailbox_key: &MailboxKey,
    ) -> impl Future<Output = Result<Vec<Vec<u8>>, TransportError>> + Send {
        std::future::ready(Err(TransportError::TimedOut))
    }

    fn confirm(
        &mut self,
        _mailbox_key: &MailboxKey,
        _confirm_ts_ms: u64,
        _digests: &MailboxBlobDigests,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        std::future::ready(Err(TransportError::TimedOut))
    }
}

/// A class N connection that never exists: a put times out and the intro queue
/// is the one of `impl_no_intro_queue`.
#[derive(Debug, Clone)]
pub(crate) struct NoOutbound;

impl OutboundNode for NoOutbound {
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

impl_no_intro_queue!(NoOutbound);

/// How many `DeviceList` fetches `requests` hold.
pub(crate) fn device_list_fetches(requests: &[DirectoryRequest]) -> usize {
    requests
        .iter()
        .filter(|request| {
            matches!(
                request,
                DirectoryRequest::FetchRecord {
                    kind: RecordKind::DeviceList,
                    ..
                }
            )
        })
        .count()
}

/// The bytes of `publication.signed.v1` for these numbers: the format byte 1 and
/// the two numbers as `u64` in big-endian order, 17 bytes.
pub(crate) fn counter_record(bundle_version: u64, batch_sequence: u64) -> Vec<u8> {
    let mut record = vec![1];
    record.extend(bundle_version.to_be_bytes());
    record.extend(batch_sequence.to_be_bytes());
    record
}

pub(crate) fn bundle_in(request: &DirectoryRequest) -> DeviceBundle {
    let DirectoryRequest::PublishBundle(bundle) = request else {
        panic!("not a bundle: {request:?}");
    };
    (**bundle).clone()
}

pub(crate) fn batch_in(request: &DirectoryRequest) -> pigeon_proto::directory::PrekeyBatch {
    let DirectoryRequest::PublishPrekeys(batch) = request else {
        panic!("not a batch: {request:?}");
    };
    (**batch).clone()
}
