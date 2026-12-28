// SPDX-License-Identifier: AGPL-3.0-only
//! A directory in memory for the first publication of a real account, so a
//! test makes an account a node confirmed with no node.
//!
//! It replaces the transport only: the account, its keys, its records and
//! every signature are the ones of the account library, and the library itself
//! compares what it published with what it reads back. The directory checks
//! nothing. The checks of a real node are proven by the node and by the tests
//! with a node.

use std::future::ready;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use pigeon_proto::directory::{DirectoryRequest, DirectoryResponse, ErrorCode, RecordKind};
use pigeon_proto::identity_records::{DeviceList, DeviceState, Signed};
use pigeon_sdk::{
    error::TransportError,
    linking_code::check_node_address,
    port::{DirectoryConnector, DirectoryNode, ViaClient},
};

/// How many requests a whole first publication sends: the two records, the
/// bundle, the prekeys, and the two records read back.
pub const FIRST_PUBLICATION_REQUESTS: usize = 6;

/// The peer id a connection proves when it is another node than the one its
/// address names.
const ANOTHER_PEER_ID: &[u8] = b"another node";

/// What a directory does with a connection and its requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answers {
    /// It takes every request and serves the records back.
    All,
    /// It answers this many requests of a connection and is silent from then
    /// on: every later request times out.
    SilentAfter(usize),
    /// It takes no connection: the dial times out.
    NoConnection,
    /// The connection proves another peer id than its address names.
    AnotherNode,
    /// It refuses every request with this code.
    Refuses(ErrorCode),
    /// It takes every record and serves back other bytes.
    OtherRecords,
    /// It takes every request and serves the first list of devices it ever took,
    /// as a node does that never got a later one.
    FirstList,
    /// It takes every record and refuses every bundle: it says that it holds a
    /// far higher number than any this device signed.
    BeyondWindow,
}

/// The number that [`Answers::BeyondWindow`] says it holds.
const FAR_ABOVE: u64 = 1_000_000;

/// The records a directory took, oldest first.
type Records = Arc<Mutex<Vec<(RecordKind, Vec<u8>)>>>;

/// Opens connections to one directory in memory, which starts empty and holds
/// what every connection published. Each connection proves the peer id its
/// address names. Clones share what the directory holds and answers, so a test
/// changes the answers between two sends.
#[derive(Clone)]
pub struct MemoryDirectories {
    answers: Arc<Mutex<Answers>>,
    dials: Arc<AtomicUsize>,
    records: Records,
}

impl MemoryDirectories {
    /// Directories that do `answers`.
    pub fn new(answers: Answers) -> Self {
        Self {
            answers: Arc::new(Mutex::new(answers)),
            dials: Arc::default(),
            records: Arc::default(),
        }
    }

    /// From the next connection on the directories do `answers`.
    pub fn now(&self, answers: Answers) {
        *self.answers.lock().unwrap_or_else(PoisonError::into_inner) = answers;
    }

    /// How many devices the served list names that are not revoked.
    pub fn listed_devices(&self) -> usize {
        self.listed_keys().len()
    }

    /// The keys of the devices the served list names that are not revoked, in
    /// their serialized form.
    pub fn listed_keys(&self) -> Vec<Vec<u8>> {
        let records = self.records.lock().unwrap_or_else(PoisonError::into_inner);
        let served = records
            .iter()
            .rev()
            .find(|(kind, _)| *kind == RecordKind::DeviceList);
        let Some(Ok(list)) = served.map(|(_, bytes)| Signed::<DeviceList>::decode(bytes)) else {
            panic!("no list of devices is served");
        };
        let devices = list.fields.devices.iter();
        devices
            .filter(|entry| entry.state == DeviceState::Listed)
            .map(|entry| entry.auth_public_key.to_vec())
            .collect()
    }

    /// How many connections were asked for.
    pub fn dials(&self) -> usize {
        self.dials.load(Ordering::SeqCst)
    }
}

impl DirectoryConnector for MemoryDirectories {
    type Node = MemoryDirectory;

    fn connect_directory(
        &self,
        _entry: pigeon_sdk::port::NetworkEntry<'_>,
        address: &str,
    ) -> impl Future<Output = Result<MemoryDirectory, TransportError>> + Send {
        self.dials.fetch_add(1, Ordering::SeqCst);
        let answers = *self.answers.lock().unwrap_or_else(PoisonError::into_inner);
        let Ok((_, peer_id)) = check_node_address(address) else {
            return ready(Err(TransportError::InvalidAddress));
        };
        let connection = |peer_id| MemoryDirectory {
            peer_id,
            answers,
            taken: 0,
            records: Arc::clone(&self.records),
        };
        ready(match answers {
            Answers::NoConnection => Err(TransportError::TimedOut),
            Answers::AnotherNode => Ok(connection(ANOTHER_PEER_ID.to_vec())),
            Answers::All
            | Answers::SilentAfter(_)
            | Answers::Refuses(_)
            | Answers::OtherRecords
            | Answers::FirstList
            | Answers::BeyondWindow => Ok(connection(peer_id.to_bytes())),
        })
    }
}

/// One connection to a directory in memory.
pub struct MemoryDirectory {
    peer_id: Vec<u8>,
    answers: Answers,
    taken: usize,
    records: Records,
}

impl DirectoryNode for MemoryDirectory {
    fn node_peer_id(&self) -> Vec<u8> {
        self.peer_id.clone()
    }

    fn request(
        &mut self,
        request: DirectoryRequest,
        _via: &ViaClient,
    ) -> impl Future<Output = Result<DirectoryResponse, TransportError>> + Send {
        let before = self.taken;
        self.taken += 1;
        ready(match self.answers {
            Answers::SilentAfter(answered) if before >= answered => Err(TransportError::TimedOut),
            Answers::Refuses(code) => Ok(DirectoryResponse::error(code)),
            Answers::All
            | Answers::SilentAfter(_)
            | Answers::NoConnection
            | Answers::AnotherNode
            | Answers::OtherRecords
            | Answers::FirstList
            | Answers::BeyondWindow => Ok(self.answer(request)),
        })
    }
}

impl MemoryDirectory {
    /// What the directory answers to `request`. A first publication sends the
    /// four requests that are served; every other one is refused. A record it
    /// serves is the last one it took of its kind, unless its answers say
    /// otherwise.
    fn answer(&self, request: DirectoryRequest) -> DirectoryResponse {
        let mut records = self.records.lock().unwrap_or_else(PoisonError::into_inner);
        match request {
            DirectoryRequest::PublishRecord { kind, record } => {
                records.push((kind, record));
                DirectoryResponse::PublishRecord { version: 1 }
            }
            DirectoryRequest::FetchRecord { kind, .. } => {
                let mut of_the_kind = records.iter().filter(|(stored, _)| *stored == kind);
                let served = if self.answers == Answers::FirstList {
                    of_the_kind.next()
                } else {
                    of_the_kind.next_back()
                };
                served.map_or_else(
                    || DirectoryResponse::error(ErrorCode::NotFound),
                    |(_, record)| {
                        let mut record = record.clone();
                        if self.answers == Answers::OtherRecords {
                            record.push(0);
                        }
                        DirectoryResponse::FetchRecord { record }
                    },
                )
            }
            DirectoryRequest::PublishBundle(_) if self.answers == Answers::BeyondWindow => {
                DirectoryResponse::stale(FAR_ABOVE)
            }
            DirectoryRequest::PublishBundle(_) => DirectoryResponse::PublishBundle { version: 1 },
            DirectoryRequest::PublishPrekeys(batch) => DirectoryResponse::PublishPrekeys {
                stored: u32::try_from(batch.one_time_prekeys.len()).unwrap_or(u32::MAX),
                rejected: 0,
            },
            DirectoryRequest::FetchBundle { .. }
            | DirectoryRequest::PublishHandle { .. }
            | DirectoryRequest::LookupHandle { .. }
            | DirectoryRequest::SearchHandles { .. }
            | DirectoryRequest::ProveAccess(_)
            | DirectoryRequest::OpenNetwork { .. }
            | DirectoryRequest::UnreadableOpenNetwork(_)
            | DirectoryRequest::Unreadable(_) => DirectoryResponse::error(ErrorCode::Invalid),
        }
    }
}
