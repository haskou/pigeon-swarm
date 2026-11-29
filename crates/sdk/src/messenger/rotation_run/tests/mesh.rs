// SPDX-License-Identifier: AGPL-3.0-only
//! The scripted nodes of the rotation tests: one in-memory network that serves
//! the records and bundles of the correspondents, takes the registrations of
//! the own mailbox and remembers every connection and request with the address
//! it went to. Only the transport is a double; the records, bundles and
//! registrations that pass through it are the real ones.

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

/// One directory request the network saw, with the address it went to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Ask {
    /// The `IdentityDoc` of an account.
    Doc([u8; 32]),
    /// The `DeviceList` of an account.
    List([u8; 32]),
    /// The bundle of a device of an account (it spends one one-time prekey).
    Bundle([u8; 32], u8),
}

/// One thing that happened, in order: what the ordering tests read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Event {
    /// A node accepted a registration at this version.
    Registered(u64),
    /// A directory request.
    Asked(Ask),
    /// An intro blob was sent to this account and device.
    IntroSent([u8; 32], u8),
    /// The queue took a batch of grant-only messages.
    Queued,
}

#[derive(Default)]
struct State {
    events: Vec<Event>,
    records: HashMap<([u8; 32], u8), Vec<u8>>,
    bundles: HashMap<([u8; 32], u8), (DeviceBundle, VecDeque<OneTimePrekey>)>,
    asks: Vec<(String, Ask)>,
    intros: Vec<([u8; 32], u8, Vec<u8>)>,
    registrations: Vec<(String, MailboxRegistration)>,
    register_attempts: Vec<MailboxRegistration>,
    register_answers: VecDeque<Result<(), TransportError>>,
    own_connections: Vec<String>,
    directory_connections: Vec<String>,
    outbound_connections: Vec<String>,
    class_u_down: bool,
    directory_down: bool,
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

    /// The node holds no record `kind` of `account` any more: a fetch gets
    /// `NotFound`.
    pub(super) fn withhold_record(&self, account: [u8; 32], kind: RecordKind) {
        self.state().records.remove(&(account, kind_key(kind)));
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

    /// The bundle of device `device_id` of `account` is served with a Kyber
    /// prekey of another key type (`0x05`, not ML-KEM-1024): a bundle that
    /// cannot start a session at the floor of the spec (section 3.12.5, "no Kyber
    /// prekey, no session").
    pub(super) fn serve_a_bundle_below_the_floor(&self, account: [u8; 32], device_id: u8) {
        if let Some((bundle, _)) = self.state().bundles.get_mut(&(account, device_id)) {
            bundle.kyber_prekey.public_key[0] = 0x05;
        }
    }

    /// The last intro blob sent to device `device_id` of `account`, if any.
    pub(super) fn intro_blob_for(&self, account: [u8; 32], device_id: u8) -> Option<Vec<u8>> {
        self.state()
            .intros
            .iter()
            .rev()
            .find(|(sent_to, device, _)| *sent_to == account && *device == device_id)
            .map(|(_, _, blob)| blob.clone())
    }

    /// Adds `event` to the log.
    pub(super) fn log(&self, event: Event) {
        self.state().events.push(event);
    }

    /// Everything that happened, in order.
    pub(super) fn events(&self) -> Vec<Event> {
        self.state().events.clone()
    }

    /// No class U connection can be made: the node does not answer.
    pub(super) fn take_class_u_down(&self) {
        self.state().class_u_down = true;
    }

    /// Class U connections work again.
    pub(super) fn bring_class_u_up(&self) {
        self.state().class_u_down = false;
    }

    /// No directory connection can be made: the node does not answer.
    pub(super) fn take_directory_down(&self) {
        self.state().directory_down = true;
    }

    /// Directory connections work again.
    pub(super) fn bring_directory_up(&self) {
        self.state().directory_down = false;
    }

    /// Every directory request, with the address it went to, in order.
    pub(super) fn asks(&self) -> Vec<(String, Ask)> {
        self.state().asks.clone()
    }

    /// The addresses every directory request went to.
    pub(super) fn directory_addresses(&self) -> Vec<String> {
        self.state()
            .asks
            .iter()
            .map(|(address, _)| address.clone())
            .collect()
    }

    /// Every registration a node accepted, with the address of the node.
    pub(super) fn registrations(&self) -> Vec<(String, MailboxRegistration)> {
        self.state().registrations.clone()
    }

    /// The next `Register`s are answered with `answers`, one each, in order; the
    /// ones after them are accepted.
    pub(super) fn answer_registrations_with(&self, answers: Vec<Result<(), TransportError>>) {
        self.state().register_answers = answers.into();
    }

    /// Every `Register` a node received, accepted or not, in order.
    pub(super) fn register_attempts(&self) -> Vec<MailboxRegistration> {
        self.state().register_attempts.clone()
    }

    /// The versions of the registrations a node accepted, in order.
    pub(super) fn registered_versions(&self) -> Vec<u64> {
        self.state()
            .registrations
            .iter()
            .map(|(_, record)| record.version())
            .collect()
    }

    /// The addresses of the class U connections that were opened.
    pub(super) fn own_connections(&self) -> Vec<String> {
        self.state().own_connections.clone()
    }

    /// The addresses of the directory connections that were opened.
    pub(super) fn directory_connections(&self) -> Vec<String> {
        self.state().directory_connections.clone()
    }

    /// How many connections of any class were asked for.
    pub(super) fn connections(&self) -> usize {
        let state = self.state();
        state.own_connections.len()
            + state.directory_connections.len()
            + state.outbound_connections.len()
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
                let answer = state
                    .records
                    .get(&(account_id, kind_key(kind)))
                    .map_or_else(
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
        state.events.push(Event::Asked(ask.clone()));
        state.asks.push((self.address.clone(), ask));
        ready(Ok(answer))
    }
}

/// A class U connection: it takes the registrations and reads nothing.
pub(super) struct MeshOwn {
    mesh: Mesh,
    address: String,
}

impl OwnMailboxNode for MeshOwn {
    fn register(
        &mut self,
        record: &MailboxRegistration,
        _permit: SendPermit<'_>,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        let mut state = self.mesh.state();
        state.register_attempts.push(*record);
        if let Some(Err(refusal)) = state.register_answers.pop_front() {
            return ready(Err(refusal));
        }
        state.events.push(Event::Registered(record.version()));
        state.registrations.push((self.address.clone(), *record));
        drop(state);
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

/// A class N connection: the rotation run opens none, so it only exists to
/// make the connector complete and every use of it is visible by its address.
pub(super) struct MeshOutbound {
    mesh: Mesh,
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
        let (account, device_id) = (*device.account_id().as_bytes(), device.device_id().get());
        let mut state = self.mesh.state();
        state.events.push(Event::IntroSent(account, device_id));
        state.intros.push((account, device_id, blob));
        drop(state);
        ready(Ok(()))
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
        let mut state = self.state();
        state.directory_connections.push(address.to_owned());
        ready(if state.directory_down {
            Err(TransportError::TimedOut)
        } else {
            Ok(MeshDirectory {
                mesh: self.clone(),
                address: address.to_owned(),
            })
        })
    }
}

impl NodeConnector for Mesh {
    type Own = MeshOwn;
    type Outbound = MeshOutbound;

    fn connect_own(
        &self,
        address: &str,
    ) -> impl Future<Output = Result<MeshOwn, TransportError>> + Send {
        let mut state = self.state();
        state.own_connections.push(address.to_owned());
        ready(if state.class_u_down {
            Err(TransportError::TimedOut)
        } else {
            Ok(MeshOwn {
                mesh: self.clone(),
                address: address.to_owned(),
            })
        })
    }

    fn connect_outbound(
        &self,
        address: &str,
    ) -> impl Future<Output = Result<MeshOutbound, TransportError>> + Send {
        self.state().outbound_connections.push(address.to_owned());
        ready(Ok(MeshOutbound { mesh: self.clone() }))
    }
}
