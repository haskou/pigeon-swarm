// SPDX-License-Identifier: AGPL-3.0-only
//! The scripted nodes of the fan-out tests: one in-memory network that serves the
//! records and bundles of the correspondents, takes the `Put`s and the intro
//! blobs of the new device and remembers every request with the address it went
//! to. Only the transport is a double; the records, bundles and blobs that pass
//! through it are the real ones.

use std::{
    collections::{HashMap, HashSet, VecDeque},
    future::{Future, ready},
    sync::{Arc, Mutex, MutexGuard},
};

use pigeon_crypto::{
    identity_records::device_list::RemoteDevice, mailbox_key::MailboxKey,
    mailbox_registration::MailboxRegistration, mailbox_write_proof::PutSigner,
};
use pigeon_proto::directory::{DirectoryRequest, DirectoryResponse, ErrorCode, RecordKind};
use pigeon_proto::{
    directory::{DeviceBundle, OneTimePrekey},
    mailbox_id::MailboxId,
    mailbox_v1::{ErrorCode as MailboxErrorCode, MailboxBlobDigests},
};

use crate::{
    error::{IntroSendError, TransportError},
    port::{
        DirectoryConnector, DirectoryNode, IntroNode, NodeConnector, OutboundNode, OwnIntroQueue,
        OwnMailboxNode, PutPermit, SendPermit, ViaClient,
    },
};

/// What the node answers to one `Put` or one intro send.
#[derive(Clone, Copy, Debug)]
pub(super) enum Answer {
    /// The blob is stored.
    Stored,
    /// The node refuses with a mailbox error code (`DENIED`, `QUOTA_EXCEEDED`).
    Refused(MailboxErrorCode),
    /// The request itself fails with a mailbox error code: on an intro send a
    /// wire failure that carries the code (`IntroSendError::Transport`), where
    /// [`Answer::Refused`] is the refusal of the blob.
    Failed(MailboxErrorCode),
    /// No answer: the request is dropped (a node limit, a lost connection).
    Dropped,
}

/// One request of the new device the network saw.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Ask {
    /// The `IdentityDoc` of an account.
    Doc([u8; 32]),
    /// The `DeviceList` of an account.
    List([u8; 32]),
    /// The bundle of a device of an account (it spends one one-time prekey).
    Bundle([u8; 32], u8),
}

/// One `Put` that reached a node, whether or not it was stored.
pub(super) struct PutAttempt {
    pub(super) address: String,
    pub(super) mailbox: [u8; 32],
    pub(super) blob: Vec<u8>,
    pub(super) stored: bool,
}

/// One intro send that reached a node.
pub(super) struct IntroAttempt {
    pub(super) account: [u8; 32],
    pub(super) device_id: u8,
    pub(super) blob: Vec<u8>,
    pub(super) stored: bool,
}

#[derive(Default)]
struct State {
    records: HashMap<([u8; 32], u8), Vec<u8>>,
    missing: HashSet<[u8; 32]>,
    bundles: HashMap<([u8; 32], u8), (DeviceBundle, VecDeque<OneTimePrekey>)>,
    asks: Vec<(String, Ask)>,
    puts: Vec<PutAttempt>,
    put_answers: HashMap<[u8; 32], VecDeque<Answer>>,
    intros: Vec<IntroAttempt>,
    intro_answers: VecDeque<Answer>,
    own_connections: Vec<String>,
    outbound_connections: Vec<String>,
}

/// The network of a test, shared by its connections and the test.
#[derive(Clone, Default)]
pub(super) struct Mesh(Arc<Mutex<State>>);

const fn kind_key(kind: RecordKind) -> u8 {
    match kind {
        RecordKind::IdentityDoc => 0,
        RecordKind::DeviceList => 1,
        RecordKind::Profile => 2,
    }
}

impl Mesh {
    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().expect("the mesh lock")
    }

    /// The node serves `bytes` as the record `kind` of `account`.
    pub(super) fn serve_record(&self, account: [u8; 32], kind: RecordKind, bytes: Vec<u8>) {
        self.state()
            .records
            .insert((account, kind_key(kind)), bytes);
    }

    /// The node serves the bundle of device `device_id` of `account` and the
    /// one-time prekeys of its batch, one per fetch.
    pub(super) fn serve_bundle(
        &self,
        account: [u8; 32],
        device_id: u8,
        bundle: DeviceBundle,
        prekeys: Vec<OneTimePrekey>,
    ) {
        self.state()
            .bundles
            .insert((account, device_id), (bundle, prekeys.into()));
    }

    /// The bytes the node serves as the record `kind` of `account`.
    pub(super) fn record(&self, account: [u8; 32], kind: RecordKind) -> Vec<u8> {
        self.state().records[&(account, kind_key(kind))].clone()
    }

    /// The node holds no record of `account`: every fetch is `NotFound`.
    pub(super) fn hide(&self, account: [u8; 32]) {
        self.state().missing.insert(account);
    }

    /// The answers of the next `Put`s into `mailbox`, one each; a `Put` after
    /// them is stored.
    pub(super) fn script_puts(&self, mailbox: [u8; 32], answers: &[Answer]) {
        self.state()
            .put_answers
            .insert(mailbox, answers.iter().copied().collect());
    }

    /// The answers of the next intro sends, one each; a send after them is
    /// stored.
    pub(super) fn script_intros(&self, answers: &[Answer]) {
        self.state().intro_answers = answers.iter().copied().collect();
    }

    /// Every directory request, with the address it went to, in order.
    pub(super) fn asks(&self) -> Vec<(String, Ask)> {
        self.state().asks.clone()
    }

    /// How many directory requests asked about `account`, of any kind.
    pub(super) fn asks_about(&self, account: [u8; 32]) -> usize {
        self.count_asks(|ask| match ask {
            Ask::Doc(asked) | Ask::List(asked) | Ask::Bundle(asked, _) => *asked == account,
        })
    }

    /// How many bundle fetches there were, all devices.
    pub(super) fn bundle_fetches(&self) -> usize {
        self.count_asks(|ask| matches!(ask, Ask::Bundle(..)))
    }

    /// How many bundle fetches asked for device `device_id` of `account`.
    pub(super) fn bundle_fetches_of(&self, account: [u8; 32], device_id: u8) -> usize {
        self.count_asks(|ask| *ask == Ask::Bundle(account, device_id))
    }

    fn count_asks(&self, wanted: impl Fn(&Ask) -> bool) -> usize {
        self.state()
            .asks
            .iter()
            .filter(|(_, ask)| wanted(ask))
            .count()
    }

    /// The blobs stored in `mailbox`, in order.
    pub(super) fn stored_in(&self, mailbox: [u8; 32]) -> Vec<Vec<u8>> {
        self.state()
            .puts
            .iter()
            .filter(|put| put.mailbox == mailbox && put.stored)
            .map(|put| put.blob.clone())
            .collect()
    }

    /// How many `Put`s into `mailbox` reached a node, stored or not.
    pub(super) fn put_attempts(&self, mailbox: [u8; 32]) -> usize {
        self.state()
            .puts
            .iter()
            .filter(|put| put.mailbox == mailbox)
            .count()
    }

    /// How many `Put`s reached a node in all.
    pub(super) fn all_put_attempts(&self) -> usize {
        self.state().puts.len()
    }

    /// The addresses every `Put` went to.
    pub(super) fn put_addresses(&self) -> Vec<String> {
        self.state()
            .puts
            .iter()
            .map(|put| put.address.clone())
            .collect()
    }

    /// The intro blobs a node stored, with the account and device id they were
    /// for.
    pub(super) fn stored_intros(&self) -> Vec<([u8; 32], u8, Vec<u8>)> {
        self.state()
            .intros
            .iter()
            .filter(|intro| intro.stored)
            .map(|intro| (intro.account, intro.device_id, intro.blob.clone()))
            .collect()
    }

    /// How many intro sends reached a node.
    pub(super) fn intro_attempts(&self) -> usize {
        self.state().intros.len()
    }

    /// Every connection the new device opened, class U and class N, by address.
    pub(super) fn connection_addresses(&self) -> Vec<String> {
        let state = self.state();
        state
            .own_connections
            .iter()
            .chain(&state.outbound_connections)
            .cloned()
            .collect()
    }

    /// The addresses of the class U connections.
    pub(super) fn own_connections(&self) -> Vec<String> {
        self.state().own_connections.clone()
    }

    /// How many connections of any class were opened.
    pub(super) fn connections(&self) -> usize {
        let state = self.state();
        state.own_connections.len() + state.outbound_connections.len()
    }
}

/// A directory connection to the mesh.
pub(super) struct MeshDirectory {
    mesh: Mesh,
    address: String,
}

impl DirectoryNode for MeshDirectory {
    fn node_peer_id(&self) -> Vec<u8> {
        b"mesh node".to_vec()
    }

    fn request(
        &mut self,
        request: DirectoryRequest,
        _via: &ViaClient,
    ) -> impl Future<Output = Result<DirectoryResponse, TransportError>> + Send {
        let mut state = self.mesh.state();
        let (ask, answer) = match request {
            DirectoryRequest::FetchRecord { kind, account_id } => {
                let ask = match kind {
                    RecordKind::IdentityDoc => Ask::Doc(account_id),
                    _ => Ask::List(account_id),
                };
                let served = state.records.get(&(account_id, kind_key(kind)));
                let answer = match served {
                    Some(record) if !state.missing.contains(&account_id) => {
                        DirectoryResponse::FetchRecord {
                            record: record.clone(),
                        }
                    }
                    _ => DirectoryResponse::error(ErrorCode::NotFound),
                };
                (ask, answer)
            }
            DirectoryRequest::FetchBundle {
                account_id,
                device_id,
            } => {
                let answer = match state.bundles.get_mut(&(account_id, device_id)) {
                    Some((bundle, prekeys)) => DirectoryResponse::FetchBundle {
                        bundle: Box::new(bundle.clone()),
                        one_time_prekey: prekeys.pop_front(),
                    },
                    None => DirectoryResponse::error(ErrorCode::NotFound),
                };
                (Ask::Bundle(account_id, device_id), answer)
            }
            _ => return ready(Ok(DirectoryResponse::error(ErrorCode::Invalid))),
        };
        state.asks.push((self.address.clone(), ask));
        ready(Ok(answer))
    }
}

/// A class U connection: it registers and reads nothing of interest.
pub(super) struct MeshOwn;

impl OwnMailboxNode for MeshOwn {
    fn register(
        &mut self,
        _record: &MailboxRegistration,
        _permit: SendPermit<'_>,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        ready(Ok(()))
    }

    fn fetch(
        &mut self,
        _mailbox_key: &MailboxKey,
    ) -> impl Future<Output = Result<Vec<Vec<u8>>, TransportError>> + Send {
        ready(Ok(Vec::new()))
    }

    fn confirm(
        &mut self,
        _mailbox_key: &MailboxKey,
        _confirm_ts_ms: u64,
        _digests: &MailboxBlobDigests,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        ready(Ok(()))
    }
}

/// A class N connection: it takes the `Put`s and the intro sends.
pub(super) struct MeshOutbound {
    mesh: Mesh,
    address: String,
}

impl OutboundNode for MeshOutbound {
    fn put(
        &mut self,
        mailbox: &MailboxId,
        blob: Vec<u8>,
        _write_key: &dyn PutSigner,
        _timestamp_ms: u64,
        _permit: PutPermit<'_>,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        let mailbox = *mailbox.as_bytes();
        let mut state = self.mesh.state();
        let answer = state
            .put_answers
            .get_mut(&mailbox)
            .and_then(VecDeque::pop_front)
            .unwrap_or(Answer::Stored);
        state.puts.push(PutAttempt {
            address: self.address.clone(),
            mailbox,
            blob,
            stored: matches!(answer, Answer::Stored),
        });
        ready(match answer {
            Answer::Stored => Ok(()),
            Answer::Refused(code) | Answer::Failed(code) => Err(TransportError::Rejected(code)),
            Answer::Dropped => Err(TransportError::TimedOut),
        })
    }
}

impl IntroNode for MeshOutbound {
    fn send_intro(
        &mut self,
        device: &RemoteDevice,
        blob: Vec<u8>,
        _permit: SendPermit<'_>,
    ) -> impl Future<Output = Result<(), IntroSendError>> + Send {
        let mut state = self.mesh.state();
        let answer = state.intro_answers.pop_front().unwrap_or(Answer::Stored);
        state.intros.push(IntroAttempt {
            account: *device.account_id().as_bytes(),
            device_id: device.device_id().get(),
            blob,
            stored: matches!(answer, Answer::Stored),
        });
        ready(match answer {
            Answer::Stored => Ok(()),
            Answer::Refused(_) => Err(IntroSendError::TicketRefused),
            Answer::Failed(code) => Err(IntroSendError::Transport(TransportError::Rejected(code))),
            Answer::Dropped => Err(IntroSendError::Transport(TransportError::TimedOut)),
        })
    }

    fn read_own_intro(
        &mut self,
        _own: &OwnIntroQueue<'_>,
        _permit: SendPermit<'_>,
    ) -> impl Future<Output = Result<Vec<Vec<u8>>, TransportError>> + Send {
        ready(Ok(Vec::new()))
    }

    fn confirm_own_intro(
        &mut self,
        _own: &OwnIntroQueue<'_>,
        _names: &pigeon_proto::mailbox_v1::IntroBlobNames,
        _permit: SendPermit<'_>,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        ready(Ok(()))
    }
}

impl DirectoryConnector for Mesh {
    type Node = MeshDirectory;

    fn connect_directory(
        &self,
        address: &str,
    ) -> impl Future<Output = Result<MeshDirectory, TransportError>> + Send {
        ready(Ok(MeshDirectory {
            mesh: self.clone(),
            address: address.to_owned(),
        }))
    }
}

impl NodeConnector for Mesh {
    type Own = MeshOwn;
    type Outbound = MeshOutbound;

    fn connect_own(
        &self,
        address: &str,
    ) -> impl Future<Output = Result<MeshOwn, TransportError>> + Send {
        self.state().own_connections.push(address.to_owned());
        ready(Ok(MeshOwn))
    }

    fn connect_outbound(
        &self,
        address: &str,
    ) -> impl Future<Output = Result<MeshOutbound, TransportError>> + Send {
        self.state().outbound_connections.push(address.to_owned());
        ready(Ok(MeshOutbound {
            mesh: self.clone(),
            address: address.to_owned(),
        }))
    }
}
