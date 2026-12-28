// SPDX-License-Identifier: AGPL-3.0-only
//! The directory of Bob's intro node, and a connector whose nodes are the stand-ins of these tests.
//! The directory remembers every request in order and answers as the test says: it takes what it
//! is given, fails, never answers, or says something else than what it did.

use std::{
    future::{Future, ready},
    sync::{Arc, Mutex, MutexGuard},
};

use pigeon_crypto::mailbox_write_proof::PutSigner;
use pigeon_proto::{
    directory::{
        DeviceBundle, DirectoryRequest, DirectoryResponse, ErrorCode, PrekeyBatch, RecordKind,
    },
    mailbox_id::MailboxId,
};

use super::super::doubles::{NamedConnection, Node, OwnConnection};
use crate::{
    error::TransportError,
    port::{DirectoryConnector, DirectoryNode, NodeConnector, OutboundNode, PutPermit, ViaClient},
};

/// The most keys a node pools for a device.
const POOL_CAP: usize = 100;

/// One request the directory got.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Asked {
    Bundle(Box<DeviceBundle>),
    Batch(PrekeyBatch),
    /// A record of an account was asked for.
    Record,
}

/// What the directory does with a bundle or a batch.
#[derive(Clone, Debug, Default)]
pub(super) enum Answer {
    /// Takes it and says so.
    #[default]
    Takes,
    /// Gets it, and the request fails with this error.
    Fails(TransportError),
    /// Gets it and never answers.
    Never,
    /// Answers this to a batch, whatever it did with it.
    Says(fn(&PrekeyBatch) -> DirectoryResponse),
}

/// What a test does between a request and its answer.
type Hook = Box<dyn FnOnce() + Send>;

#[derive(Default)]
struct State {
    asked: Vec<Asked>,
    bundles: Answer,
    batches: Answer,
    pooled: usize,
    device_lists: Vec<([u8; 32], Vec<u8>)>,
    /// The next dials of the connector fail.
    is_down: bool,
    before_answer: Option<Hook>,
    /// The class and the address of every dial.
    dials: Vec<(&'static str, String)>,
}

/// The directory of a test, shared by its connections and the test.
#[derive(Default)]
pub(super) struct IntroDirectory {
    state: Arc<Mutex<State>>,
    /// The request of this connection that got no answer and that a dropped call left out.
    out: Option<DirectoryRequest>,
}

/// Another connection to the same directory.
impl Clone for IntroDirectory {
    fn clone(&self) -> Self {
        Self {
            state: Arc::clone(&self.state),
            out: None,
        }
    }
}

impl IntroDirectory {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap()
    }

    /// Every bundle from now on gets `answer`.
    pub(super) fn answer_bundles(&self, answer: Answer) {
        self.state().bundles = answer;
    }

    /// Every batch from now on gets `answer`.
    pub(super) fn answer_batches(&self, answer: Answer) {
        self.state().batches = answer;
    }

    /// `hook` runs once, when the next bundle arrived and before its answer.
    pub(super) fn before_next_answer(&self, hook: impl FnOnce() + Send + 'static) {
        self.state().before_answer = Some(Box::new(hook));
    }

    fn run_the_hook(&self) {
        let hook = self.state().before_answer.take();
        if let Some(hook) = hook {
            hook();
        }
    }

    /// The directory serves `list` as the `DeviceList` of `account`.
    pub(super) fn serve_list(&self, account: [u8; 32], list: Vec<u8>) {
        self.state().device_lists.push((account, list));
    }

    /// Whether the dials of a [`Net`] fail from now on.
    pub(super) fn set_down(&self, is_down: bool) {
        self.state().is_down = is_down;
    }

    /// Every request so far, in order.
    pub(super) fn asked(&self) -> Vec<Asked> {
        self.state().asked.clone()
    }

    /// The requests since the last call of this, in order.
    pub(super) fn take_asked(&self) -> Vec<Asked> {
        std::mem::take(&mut self.state().asked)
    }

    /// The versions of the bundles so far, in order.
    pub(super) fn bundle_versions(&self) -> Vec<u64> {
        let versions = self.asked().into_iter().filter_map(|asked| match asked {
            Asked::Bundle(bundle) => Some(bundle.version),
            Asked::Batch(_) | Asked::Record => None,
        });
        versions.collect()
    }

    /// How many batches it got so far.
    pub(super) fn batches(&self) -> usize {
        let asked = self.asked();
        asked
            .iter()
            .filter(|asked| matches!(asked, Asked::Batch(_)))
            .count()
    }

    /// The dials of a [`Net`] so far, in order.
    pub(super) fn dials(&self) -> Vec<(&'static str, String)> {
        self.state().dials.clone()
    }

    fn dial(&self, class: &'static str, address: &str) -> bool {
        let mut state = self.state();
        state.dials.push((class, address.to_owned()));
        !state.is_down
    }

    /// The answer to `request`; `None` for one that never comes.
    fn answer(
        &self,
        request: DirectoryRequest,
    ) -> Option<Result<DirectoryResponse, TransportError>> {
        let mut state = self.state();
        match request {
            DirectoryRequest::PublishBundle(bundle) => {
                let version = bundle.version;
                state.asked.push(Asked::Bundle(bundle));
                match state.bundles.clone() {
                    Answer::Takes => Some(Ok(DirectoryResponse::PublishBundle { version })),
                    Answer::Fails(error) => Some(Err(error)),
                    Answer::Never => None,
                    Answer::Says(_) => unreachable!("only a batch is answered so"),
                }
            }
            DirectoryRequest::PublishPrekeys(batch) => {
                state.asked.push(Asked::Batch((*batch).clone()));
                match state.batches.clone() {
                    Answer::Takes => Some(Ok(state.pool(&batch))),
                    Answer::Fails(error) => Some(Err(error)),
                    Answer::Never => None,
                    Answer::Says(says) => Some(Ok(says(&batch))),
                }
            }
            DirectoryRequest::FetchRecord { kind, account_id } => {
                state.asked.push(Asked::Record);
                let lists = state.device_lists.iter();
                let served = lists
                    .filter(|_| kind == RecordKind::DeviceList)
                    .find(|(account, _)| *account == account_id);
                Some(Ok(served.map_or_else(
                    || DirectoryResponse::error(ErrorCode::NotFound),
                    |(_, record)| DirectoryResponse::FetchRecord {
                        record: record.clone(),
                    },
                )))
            }
            _ => Some(Ok(DirectoryResponse::error(ErrorCode::Invalid))),
        }
    }
}

impl State {
    /// Pools the keys of `batch` there is room for, as an honest node does.
    fn pool(&mut self, batch: &PrekeyBatch) -> DirectoryResponse {
        let offered = batch.one_time_prekeys.len();
        let taken = offered.min(POOL_CAP - self.pooled);
        self.pooled += taken;
        DirectoryResponse::PublishPrekeys {
            stored: u32::try_from(self.pooled).unwrap(),
            rejected: u32::try_from(offered - taken).unwrap(),
        }
    }
}

impl DirectoryNode for IntroDirectory {
    fn node_peer_id(&self) -> Vec<u8> {
        b"the intro node".to_vec()
    }

    async fn request_on(
        &mut self,
        request: DirectoryRequest,
        via: &ViaClient,
    ) -> Result<DirectoryResponse, TransportError> {
        if self.out.as_ref() == Some(&request) {
            std::future::pending().await
        } else {
            self.request(request, via).await
        }
    }

    fn forget_request(&mut self) {
        self.out = None;
    }

    async fn request(
        &mut self,
        request: DirectoryRequest,
        _via: &ViaClient,
    ) -> Result<DirectoryResponse, TransportError> {
        self.out = None;
        if matches!(request, DirectoryRequest::PublishBundle(_)) {
            self.run_the_hook();
        }
        if let Some(answer) = self.answer(request.clone()) {
            return answer;
        }
        self.out = Some(request);
        std::future::pending().await
    }
}

/// The nodes of a messenger: the queues of `node`, and `directory`, which also remembers the
/// dials of every class.
pub(super) struct Net {
    pub(super) node: Node,
    pub(super) directory: IntroDirectory,
}

impl NodeConnector for Net {
    type Own = OwnConnection;
    type Outbound = NamedConnection;

    fn connect_own(
        &self,
        _network: &crate::NetworkId,
        address: &str,
    ) -> impl Future<Output = Result<OwnConnection, TransportError>> + Send {
        self.directory.dial("own", address);
        ready(Ok(OwnConnection(self.node.clone())))
    }

    fn connect_outbound(
        &self,
        _entry: crate::port::NetworkEntry<'_>,
        address: &str,
    ) -> impl Future<Output = Result<NamedConnection, TransportError>> + Send {
        self.directory.dial("outbound", address);
        ready(Ok(NamedConnection(self.node.clone())))
    }
}

impl DirectoryConnector for Net {
    type Node = IntroDirectory;

    fn connect_directory(
        &self,
        _entry: crate::port::NetworkEntry<'_>,
        address: &str,
    ) -> impl Future<Output = Result<IntroDirectory, TransportError>> + Send {
        ready(if self.directory.dial("directory", address) {
            Ok(self.directory.clone())
        } else {
            Err(TransportError::TimedOut)
        })
    }
}

/// Nothing is put through these nodes.
impl OutboundNode for NamedConnection {
    fn put(
        &mut self,
        _mailbox: &MailboxId,
        _blob: Vec<u8>,
        _write_key: &dyn PutSigner,
        _timestamp_ms: u64,
        _permit: PutPermit<'_>,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        ready(Err(TransportError::TimedOut))
    }
}
