// SPDX-License-Identifier: AGPL-3.0-only
//! The directory node of the username tests of the handle: it keeps the handle records it is
//! sent, serves them under their key, serves the identity records a test gives it, and answers a
//! publish as the test scripts it. Only the node is a double; the accounts, the records and the
//! signatures that pass through it are the real ones.

use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, Mutex, MutexGuard},
};

use pigeon_proto::directory::{
    DirectoryRequest, DirectoryResponse, ErrorCode, HandleIndexKind, HandlePublishOutcome,
    RecordKind,
};

use super::net::Gate;
use crate::{
    error::TransportError,
    linking::ListNode,
    port::{DirectoryNode, ViaClient},
    test_support::mesh::kind_key,
};

/// Code of a test that the node runs once while it answers.
type Hook = Box<dyn FnOnce() + Send>;

#[derive(Default)]
struct State {
    /// Every record sent, in order, under the index and key it was sent.
    published: Vec<(HandleIndexKind, [u8; 32], Vec<u8>)>,
    /// What the next publishes answer; a publish after the script is stored.
    answers: VecDeque<HandlePublishOutcome>,
    /// The identity records served, by account and kind.
    records: HashMap<([u8; 32], u8), Vec<u8>>,
    /// The kinds of the requests received, in order.
    requests: Vec<&'static str>,
    /// How many requests are left to the one that runs the hook, and the hook.
    hook: Option<(usize, Hook)>,
    /// A batch of prekeys waits here for its answer.
    prekeys_gate: Option<Arc<Gate>>,
}

/// What the node of one test keeps.
#[derive(Default)]
pub(super) struct Names(Mutex<State>);

impl Names {
    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().expect("names node state")
    }

    /// Every batch of prekeys waits at `gate` for its answer.
    pub(super) fn hold_prekeys(&self, gate: &Arc<Gate>) {
        self.state().prekeys_gate = Some(Arc::clone(gate));
    }

    /// A slow answer to `request`, when the test asked for one.
    async fn wait_for(&self, request: &DirectoryRequest) {
        let gate = {
            let mut state = self.state();
            match (request, state.prekeys_gate.clone()) {
                (DirectoryRequest::PublishPrekeys(_), Some(gate)) => {
                    state.requests.push("held prekeys");
                    gate
                }
                _ => return,
            }
        };
        gate.pass().await;
    }

    /// The next publishes are answered with `answers`, in order.
    pub(super) fn answer_publishes(&self, answers: &[HandlePublishOutcome]) {
        self.state().answers = answers.iter().copied().collect();
    }

    /// Serves `record` of `kind` for `account`.
    pub(super) fn serve(&self, account: [u8; 32], kind: RecordKind, record: Vec<u8>) {
        self.state()
            .records
            .insert((account, kind_key(kind)), record);
    }

    /// Puts `record` under `key` as if it had been published there.
    pub(super) fn plant(&self, index: HandleIndexKind, key: [u8; 32], record: Vec<u8>) {
        self.state().published.push((index, key, record));
    }

    /// How many records the node holds in all.
    pub(super) fn total(&self) -> usize {
        self.state().published.len()
    }

    /// The kinds of the requests received, in order: `publish`, `lookup`, `search`, `fetch` and
    /// `prekeys` for a batch of prekeys, which it refuses.
    pub(super) fn requests(&self) -> Vec<&'static str> {
        self.state().requests.clone()
    }

    /// The request number `number` from now on (1 is the next) is answered at once, after `hook` ran:
    /// what the hook does is there at the same poll as the answer.
    pub(super) fn before_the_answer(&self, number: usize, hook: impl FnOnce() + Send + 'static) {
        self.state().hook = Some((number, Box::new(hook)));
    }

    fn run_the_hook(&self) {
        let due = {
            let mut state = self.state();
            if let Some((left, _)) = &mut state.hook {
                *left -= 1;
            }
            state.hook.take_if(|(left, _)| *left == 0)
        };
        if let Some((_, hook)) = due {
            hook();
        }
    }

    fn answer(&self, request: DirectoryRequest) -> DirectoryResponse {
        let mut state = self.state();
        match request {
            DirectoryRequest::PublishHandle {
                index_kind,
                index_key,
                record,
                ..
            } => {
                state.requests.push("publish");
                let outcome =
                    state
                        .answers
                        .pop_front()
                        .unwrap_or_else(|| HandlePublishOutcome::Stored {
                            version: u64::try_from(state.published.len()).unwrap_or(u64::MAX) + 1,
                        });
                if outcome.is_held() {
                    state.published.push((index_kind, index_key, record));
                }
                DirectoryResponse::PublishHandle(outcome)
            }
            DirectoryRequest::LookupHandle { index_key, .. } => {
                state.requests.push("lookup");
                served(&state, HandleIndexKind::FullHandle, index_key)
            }
            DirectoryRequest::SearchHandles { name_key, .. } => {
                state.requests.push("search");
                served(&state, HandleIndexKind::Name, name_key)
            }
            DirectoryRequest::FetchRecord { kind, account_id } => {
                state.requests.push("fetch");
                state
                    .records
                    .get(&(account_id, kind_key(kind)))
                    .map_or_else(
                        || DirectoryResponse::error(ErrorCode::NotFound),
                        |record| DirectoryResponse::FetchRecord {
                            record: record.clone(),
                        },
                    )
            }
            DirectoryRequest::PublishPrekeys(_) => {
                state.requests.push("prekeys");
                DirectoryResponse::error(ErrorCode::Invalid)
            }
            _ => DirectoryResponse::error(ErrorCode::Invalid),
        }
    }
}

/// One page with every record held under `key`.
fn served(state: &State, index: HandleIndexKind, key: [u8; 32]) -> DirectoryResponse {
    DirectoryResponse::FetchHandles {
        records: state
            .published
            .iter()
            .filter(|(kind, held, _)| *kind == index && *held == key)
            .map(|(_, _, record)| record.clone())
            .collect(),
        next_after: None,
        key_capacity: 8,
    }
}

/// A directory connection of the handle tests: the node that serves one device list, or the node
/// of the username tests.
pub(super) enum Directory {
    List(ListNode),
    Names(Arc<Names>),
}

impl DirectoryNode for Directory {
    fn node_peer_id(&self) -> Vec<u8> {
        match self {
            Self::List(node) => node.node_peer_id(),
            Self::Names(_) => b"names node".to_vec(),
        }
    }

    async fn request(
        &mut self,
        request: DirectoryRequest,
        via: &ViaClient,
    ) -> Result<DirectoryResponse, TransportError> {
        match self {
            Self::List(node) => node.request(request, via).await,
            Self::Names(names) => {
                names.run_the_hook();
                names.wait_for(&request).await;
                Ok(names.answer(request))
            }
        }
    }
}
