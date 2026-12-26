// SPDX-License-Identifier: AGPL-3.0-only
//! The directory connection of the tail tests: a [`MemoryDirectory`] that
//! records every request that reached it, in order, and can lose one.

use std::{
    future::Future,
    pin::pin,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    task::{Context, Poll, Waker},
};

use pigeon_proto::directory::{DirectoryRequest, DirectoryResponse, ErrorCode};

use crate::{error::TransportError, port::DirectoryNode, scripted::MemoryDirectory};

/// What a request asks, for the order the tests state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    /// Publishing a record (the set-up of the scene).
    Record,
    /// Fetching the `DeviceList`.
    FetchListing,
    /// Publishing the bundle.
    Bundle,
    /// Publishing the batch of one-time prekeys.
    Prekeys,
    /// Fetching a bundle (the contact that writes to the new device).
    FetchBundle,
}

/// What the in-memory directory answers. Its answer is a future that is ready
/// at once, so one poll with a waker that does nothing reads it.
fn answer_now(
    directory: &mut MemoryDirectory,
    request: DirectoryRequest,
) -> Result<DirectoryResponse, TransportError> {
    let via = crate::port::ViaClient::for_test();
    let mut answer = pin!(directory.request(request, &via));
    match answer
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(result) => result,
        Poll::Pending => Err(TransportError::TimedOut),
    }
}

fn kind_of(request: &DirectoryRequest) -> Option<Kind> {
    match request {
        DirectoryRequest::PublishRecord { .. } => Some(Kind::Record),
        DirectoryRequest::FetchRecord { .. } => Some(Kind::FetchListing),
        DirectoryRequest::PublishBundle(_) => Some(Kind::Bundle),
        DirectoryRequest::PublishPrekeys(_) => Some(Kind::Prekeys),
        DirectoryRequest::FetchBundle { .. } => Some(Kind::FetchBundle),
        DirectoryRequest::PublishHandle { .. }
        | DirectoryRequest::LookupHandle { .. }
        | DirectoryRequest::SearchHandles { .. }
        | DirectoryRequest::ProveAccess(_)
        | DirectoryRequest::OpenNetwork { .. }
        | DirectoryRequest::UnreadableOpenNetwork(_)
        | DirectoryRequest::Unreadable(_) => None,
    }
}

/// How a request is lost.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Loss {
    /// The request never reaches the node.
    BeforeTheNode,
    /// The node answers, and the answer is lost on the way back.
    TheAnswer,
}

struct State {
    directory: MemoryDirectory,
    peer_id: Vec<u8>,
    loses: Option<(Kind, Loss)>,
    /// Requests the node answers `STALE` once instead of handling them: the kind
    /// and the floor the answer reports (`None` for a faulty node that reports
    /// none).
    stales: Vec<(Kind, Option<u64>)>,
}

/// A shared handle: the tests keep one and give a clone to the client.
/// Stays a hand double: it wraps a `MemoryDirectory` that keeps what is published,
/// which `Mesh` does not, and orders its requests by `Kind`.
#[derive(Clone)]
pub(super) struct Node(Arc<Mutex<State>>);

impl Node {
    pub(super) fn new(peer_id: &[u8]) -> Self {
        Self(Arc::new(Mutex::new(State {
            directory: MemoryDirectory::default(),
            peer_id: peer_id.to_vec(),
            loses: None,
            stales: Vec::new(),
        })))
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The next request of `kind` is lost the way `loss` says, once.
    pub(super) fn lose_once(&self, kind: Kind, loss: Loss) {
        self.state().loses = Some((kind, loss));
    }

    /// The next request of `kind` is answered `STALE` reporting `current`, once;
    /// the node does not handle it (its state is as it was), and the request is
    /// in its log.
    pub(super) fn answer_stale_once(&self, kind: Kind, current: Option<u64>) {
        self.state().stales.push((kind, current));
    }

    /// The kinds of the requests that reached the node, in order.
    pub(super) fn kinds(&self) -> Vec<Kind> {
        self.state()
            .directory
            .requests
            .iter()
            .filter_map(kind_of)
            .collect()
    }

    /// Forgets the requests so far.
    pub(super) fn clear(&self) {
        self.state().directory.requests.clear();
    }

    /// Every request of `kind` that reached the node, in order.
    pub(super) fn requests(&self, kind: Kind) -> Vec<DirectoryRequest> {
        self.state()
            .directory
            .requests
            .iter()
            .filter(|request| kind_of(request) == Some(kind))
            .cloned()
            .collect()
    }

    /// The ids of the one-time prekeys of every batch that reached the node.
    #[expect(
        clippy::wildcard_enum_match_arm,
        reason = "`DirectoryRequest` is a request enum, not a state: only `PublishPrekeys` is read"
    )]
    pub(super) fn published_prekey_ids(&self) -> Vec<u32> {
        self.requests(Kind::Prekeys)
            .into_iter()
            .flat_map(|request| match request {
                DirectoryRequest::PublishPrekeys(batch) => batch
                    .one_time_prekeys
                    .iter()
                    .map(|prekey| prekey.id)
                    .collect::<Vec<_>>(),
                _ => Vec::new(),
            })
            .collect()
    }
}

impl DirectoryNode for Node {
    fn node_peer_id(&self) -> Vec<u8> {
        self.state().peer_id.clone()
    }

    fn request(
        &mut self,
        request: DirectoryRequest,
        _via: &crate::port::ViaClient,
    ) -> impl Future<Output = Result<DirectoryResponse, TransportError>> + Send {
        let mut state = self.state();
        let loss = match state.loses {
            Some((kind, loss)) if kind_of(&request) == Some(kind) => {
                state.loses = None;
                Some(loss)
            }
            _ => None,
        };
        let answered_stale = state
            .stales
            .iter()
            .position(|(kind, _)| kind_of(&request) == Some(*kind))
            .map(|at| state.stales.remove(at).1);
        if let Some(current) = answered_stale {
            state.directory.requests.push(request);
            return std::future::ready(Ok(DirectoryResponse::Error {
                code: ErrorCode::Stale,
                current,
            }));
        }
        // A request that never reaches the node is not handed to it at all.
        let answer = if loss == Some(Loss::BeforeTheNode) {
            Err(TransportError::TimedOut)
        } else {
            answer_now(&mut state.directory, request)
        };
        std::future::ready(match loss {
            Some(_) => Err(TransportError::TimedOut),
            None => answer,
        })
    }
}
