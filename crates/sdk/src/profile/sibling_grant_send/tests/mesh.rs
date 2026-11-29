// SPDX-License-Identifier: AGPL-3.0-only
//! The scripted nodes of the sibling-step tests: one in-memory network that
//! serves the own records and the bundles of the devices, takes the intro blobs
//! and the `Put`s of the rotating device, and remembers every request with the
//! address it went to. Only the transport is a double; the records, bundles and
//! blobs that pass through it are the real ones.

use std::{
    collections::{HashMap, VecDeque},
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
    mailbox_v1::MailboxBlobDigests,
};

use crate::{
    error::{IntroSendError, TransportError},
    port::{
        DirectoryConnector, DirectoryNode, IntroNode, NodeConnector, OutboundNode, OwnIntroQueue,
        OwnMailboxNode, PutPermit, SendPermit, ViaClient,
    },
};

/// What the node answers to one intro send.
#[derive(Clone, Copy, Debug)]
pub(super) enum Answer {
    /// The blob is stored.
    Stored,
    /// The node refuses to give a ticket.
    Refused,
    /// No answer: the request is dropped.
    Dropped,
}

/// One directory request of the rotating device the network saw.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Ask {
    /// The `IdentityDoc` of an account.
    Doc,
    /// The `DeviceList` of an account.
    List,
    /// The bundle of a device (it spends one one-time prekey).
    Bundle(u8),
}

/// One intro send that reached a node.
pub(super) struct IntroAttempt {
    pub(super) address: String,
    pub(super) device_id: u8,
    pub(super) key: [u8; 32],
    pub(super) blob: Vec<u8>,
    pub(super) stored: bool,
}

#[derive(Default)]
struct State {
    /// The one account the network serves: a request that names another
    /// account is answered `NotFound`, so a step that asks for the wrong
    /// account (a record or a bundle) gets nothing.
    account: [u8; 32],
    records: HashMap<u8, Vec<u8>>,
    bundles: HashMap<u8, (DeviceBundle, VecDeque<OneTimePrekey>)>,
    asks: Vec<(String, Ask)>,
    puts: usize,
    intros: Vec<IntroAttempt>,
    intro_answers: VecDeque<Answer>,
    own_connections: Vec<String>,
    outbound_connections: Vec<String>,
}

/// The network of a test, shared by its connections and the test. It serves one
/// account: the own account of the household.
#[derive(Clone)]
pub(super) struct Mesh(Arc<Mutex<State>>);

const fn kind_key(kind: RecordKind) -> u8 {
    match kind {
        RecordKind::IdentityDoc => 0,
        RecordKind::DeviceList => 1,
        RecordKind::Profile => 2,
    }
}

impl Mesh {
    /// A network that serves the account `account`, and no other.
    pub(super) fn for_account(account: [u8; 32]) -> Self {
        Self(Arc::new(Mutex::new(State {
            account,
            ..State::default()
        })))
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().expect("the mesh lock")
    }

    /// The node serves `bytes` as the record `kind` of the own account.
    pub(super) fn serve_record(&self, kind: RecordKind, bytes: Vec<u8>) {
        self.state().records.insert(kind_key(kind), bytes);
    }

    /// The node serves the bundle of device `device_id` and the one-time
    /// prekeys of its batch, one per fetch.
    pub(super) fn serve_bundle(
        &self,
        device_id: u8,
        bundle: DeviceBundle,
        prekeys: Vec<OneTimePrekey>,
    ) {
        self.state()
            .bundles
            .insert(device_id, (bundle, prekeys.into()));
    }

    /// The bundle of device `device_id` is served with a Kyber prekey of another
    /// key type (`0x05`, not ML-KEM-1024): a bundle that cannot start a session
    /// at the floor of the spec (section 3.12.5, "no Kyber prekey, no session").
    pub(super) fn serve_a_bundle_below_the_floor(&self, device_id: u8) {
        if let Some((bundle, _)) = self.state().bundles.get_mut(&device_id) {
            bundle.kyber_prekey.public_key[0] = 0x05;
        }
    }

    /// The answers of the next intro sends, one each; a send after them is
    /// stored.
    pub(super) fn script_intros(&self, answers: &[Answer]) {
        self.state().intro_answers = answers.iter().copied().collect();
    }

    /// How many directory requests there were, of any kind.
    pub(super) fn requests(&self) -> usize {
        self.state().asks.len()
    }

    /// How many bundle fetches there were, for any device.
    pub(super) fn bundle_fetches(&self) -> usize {
        self.state()
            .asks
            .iter()
            .filter(|(_, ask)| matches!(ask, Ask::Bundle(_)))
            .count()
    }

    /// How many bundle fetches asked for device `device_id`.
    pub(super) fn bundle_fetches_of(&self, device_id: u8) -> usize {
        self.state()
            .asks
            .iter()
            .filter(|(_, ask)| *ask == Ask::Bundle(device_id))
            .count()
    }

    /// The one-time prekeys of device `device_id` the node still holds.
    pub(super) fn one_time_prekeys_left(&self, device_id: u8) -> usize {
        self.state()
            .bundles
            .get(&device_id)
            .map_or(0, |(_, prekeys)| prekeys.len())
    }

    /// The addresses every directory request went to, without repeats, in
    /// order.
    pub(super) fn directory_addresses(&self) -> Vec<String> {
        let mut seen: Vec<String> = Vec::new();
        for (address, _) in &self.state().asks {
            if !seen.contains(address) {
                seen.push(address.clone());
            }
        }
        seen
    }

    /// The intro blobs a node stored: device id, the key hash of the device it
    /// was for, address and bytes.
    pub(super) fn stored_intros(&self) -> Vec<(u8, [u8; 32], String, Vec<u8>)> {
        self.state()
            .intros
            .iter()
            .filter(|intro| intro.stored)
            .map(|intro| {
                (
                    intro.device_id,
                    intro.key,
                    intro.address.clone(),
                    intro.blob.clone(),
                )
            })
            .collect()
    }

    /// The addresses of every intro send that reached a node, stored or not.
    pub(super) fn intro_addresses(&self) -> Vec<String> {
        self.state()
            .intros
            .iter()
            .map(|intro| intro.address.clone())
            .collect()
    }

    /// How many `Put`s reached a node: the step never makes one.
    pub(super) fn puts(&self) -> usize {
        self.state().puts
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
                    RecordKind::IdentityDoc => Ask::Doc,
                    _ => Ask::List,
                };
                let served = state.records.get(&kind_key(kind));
                let answer = served.filter(|_| account_id == state.account).map_or_else(
                    || DirectoryResponse::error(ErrorCode::NotFound),
                    |record| DirectoryResponse::FetchRecord {
                        record: record.clone(),
                    },
                );
                (ask, answer)
            }
            DirectoryRequest::FetchBundle {
                account_id,
                device_id,
            } => {
                let own_account = account_id == state.account;
                let answer = match state.bundles.get_mut(&device_id) {
                    Some((bundle, prekeys)) if own_account => DirectoryResponse::FetchBundle {
                        bundle: Box::new(bundle.clone()),
                        one_time_prekey: prekeys.pop_front(),
                    },
                    _ => DirectoryResponse::error(ErrorCode::NotFound),
                };
                (Ask::Bundle(device_id), answer)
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
        _mailbox: &MailboxId,
        _blob: Vec<u8>,
        _write_key: &dyn PutSigner,
        _timestamp_ms: u64,
        _permit: PutPermit<'_>,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        self.mesh.state().puts += 1;
        ready(Ok(()))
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
            address: self.address.clone(),
            device_id: device.device_id().get(),
            key: device.key().device_address_hash(),
            blob,
            stored: matches!(answer, Answer::Stored),
        });
        ready(match answer {
            Answer::Stored => Ok(()),
            Answer::Refused => Err(IntroSendError::TicketRefused),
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
