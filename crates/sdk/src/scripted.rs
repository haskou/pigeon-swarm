// SPDX-License-Identifier: AGPL-3.0-only
//! Test doubles of the directory connection. They replace the transport only:
//! the records and keys that pass through them are the real ones.

use std::{
    collections::{HashMap, VecDeque},
    future::Future,
};

use pigeon_proto::directory::{DeviceBundle, OneTimePrekey};
use pigeon_proto::directory::{DirectoryRequest, DirectoryResponse, ErrorCode, RecordKind};

use crate::{
    error::TransportError,
    port::{DirectoryNode, ViaClient},
};

/// A connection that answers from a script and remembers the requests.
pub(crate) struct ScriptedNode {
    pub(crate) answers: VecDeque<DirectoryResponse>,
    pub(crate) requests: Vec<DirectoryRequest>,
}

impl ScriptedNode {
    pub(crate) fn answering(answers: Vec<DirectoryResponse>) -> Self {
        Self {
            answers: answers.into(),
            requests: Vec::new(),
        }
    }
}

impl DirectoryNode for ScriptedNode {
    fn node_peer_id(&self) -> Vec<u8> {
        b"scripted node".to_vec()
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

const fn kind_key(kind: RecordKind) -> u8 {
    match kind {
        RecordKind::IdentityDoc => 0,
        RecordKind::DeviceList => 1,
        RecordKind::Profile => 2,
    }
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
            DirectoryRequest::Unreadable(_) => DirectoryResponse::error(ErrorCode::Invalid),
        }
    }
}
