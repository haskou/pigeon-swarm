// SPDX-License-Identifier: AGPL-3.0-only
//! The scripted nodes of these tests: one in-memory network that serves the
//! records and bundles of the correspondents, answers each registration, `Put`
//! and intro send as the test scripts it (and, where a test says so, a fetch
//! about one account or every connection to one address), and remembers what
//! it was sent. Only the transport is a double; the records, bundles,
//! registrations and blobs that pass through it are the real ones.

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
    mailbox_v1::{IntroBlobNames, MailboxBlobDigests},
};

use crate::{
    error::{IntroSendError, TransportError},
    port::{
        DirectoryConnector, DirectoryNode, IntroNode, NodeConnector, OutboundNode, OwnIntroQueue,
        OwnMailboxNode, PutPermit, SendPermit, ViaClient,
    },
};

#[derive(Default)]
struct State {
    records: HashMap<([u8; 32], RecordKey), Vec<u8>>,
    bundles: HashMap<([u8; 32], u8), (DeviceBundle, VecDeque<OneTimePrekey>)>,
    register_answers: VecDeque<Result<(), TransportError>>,
    registered: Vec<u64>,
    registered_mailboxes: Vec<MailboxId>,
    asked_about: Vec<[u8; 32]>,
    put_answers: VecDeque<Result<(), TransportError>>,
    puts: Vec<MailboxId>,
    intro_answers: VecDeque<Result<(), IntroSendError>>,
    intros: Vec<([u8; 32], u8, Vec<u8>)>,
    class_u_down: bool,
    directory_connections_left: Option<usize>,
    fetch_answers: HashMap<([u8; 32], Fetch), VecDeque<FetchAnswer>>,
    silent_addresses: Vec<String>,
}

/// The two record kinds the network serves.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum RecordKey {
    IdentityDoc,
    DeviceList,
}

/// A fetch about one account whose answer a test scripts.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Fetch {
    /// The `DeviceList` of the account.
    DeviceList,
    /// The bundle of one device of the account.
    Bundle(u8),
}

/// The scripted answer to one fetch.
#[derive(Clone, Copy)]
pub(super) enum FetchAnswer {
    /// The node does not answer (a time-out, not a refusal).
    Silence,
    /// The node refuses with `NOT_FOUND`.
    NotFound,
}

/// The network of a test, shared by its connections and the test.
#[derive(Clone, Default)]
pub(super) struct Nodes(Arc<Mutex<State>>);

impl Nodes {
    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().expect("the nodes lock")
    }

    /// The network serves `doc` and `list` as the records of `account`.
    pub(super) fn serve_records(&self, account: [u8; 32], doc: Vec<u8>, list: Vec<u8>) {
        let mut state = self.state();
        state.records.insert((account, RecordKey::IdentityDoc), doc);
        state.records.insert((account, RecordKey::DeviceList), list);
    }

    /// The network serves the bundle of device `device_id` of `account` and the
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

    /// The next registrations are answered with `answers`, in order; every
    /// registration after them is accepted.
    pub(super) fn answer_registrations(
        &self,
        answers: impl IntoIterator<Item = Result<(), TransportError>>,
    ) {
        self.state().register_answers.extend(answers);
    }

    /// The next `Put`s are answered with `answers`, in order; every `Put` after
    /// them is accepted.
    pub(super) fn answer_puts(
        &self,
        answers: impl IntoIterator<Item = Result<(), TransportError>>,
    ) {
        self.state().put_answers.extend(answers);
    }

    /// The next intro sends are answered with `answers`, in order; every send
    /// after them is accepted.
    pub(super) fn answer_intros(
        &self,
        answers: impl IntoIterator<Item = Result<(), IntroSendError>>,
    ) {
        self.state().intro_answers.extend(answers);
    }

    /// The next `fetch` about `account` is answered with `answer`; the fetches
    /// after it are served as usual.
    pub(super) fn answer_fetch(&self, account: [u8; 32], fetch: Fetch, answer: FetchAnswer) {
        self.state()
            .fetch_answers
            .entry((account, fetch))
            .or_default()
            .push_back(answer);
    }

    /// No connection of any class can be made to `address`: the node there
    /// does not answer.
    pub(super) fn silence(&self, address: &str) {
        self.state().silent_addresses.push(address.to_owned());
    }

    /// No class U connection can be made: the node does not answer.
    pub(super) fn take_class_u_down(&self) {
        self.state().class_u_down = true;
    }

    /// Class U connections work again.
    pub(super) fn bring_class_u_up(&self) {
        self.state().class_u_down = false;
    }

    /// After `connections` more directory connections, no directory
    /// connection can be made: the node stops answering.
    pub(super) fn take_directory_down_after(&self, connections: usize) {
        self.state().directory_connections_left = Some(connections);
    }

    /// The version of every registration a node was sent, accepted or not, in
    /// order.
    pub(super) fn registrations_sent(&self) -> Vec<u64> {
        self.state().registered.clone()
    }

    /// The mailbox of every registration a node was sent, accepted or not, in
    /// order.
    pub(super) fn registered_mailboxes(&self) -> Vec<MailboxId> {
        self.state().registered_mailboxes.clone()
    }

    /// The account of every record or bundle a directory connection was asked
    /// for, in order.
    pub(super) fn accounts_asked_about(&self) -> Vec<[u8; 32]> {
        self.state().asked_about.clone()
    }

    /// The mailbox of every `Put` a node was sent, in order.
    pub(super) fn puts(&self) -> Vec<MailboxId> {
        self.state().puts.clone()
    }

    /// The account and device of every intro blob a node took, in order.
    pub(super) fn intro_recipients(&self) -> Vec<([u8; 32], u8)> {
        self.state()
            .intros
            .iter()
            .map(|(account, device, _)| (*account, *device))
            .collect()
    }
}

/// A directory connection to the network.
pub(super) struct NodesDirectory(Nodes);

impl DirectoryNode for NodesDirectory {
    fn node_peer_id(&self) -> Vec<u8> {
        b"mesh node".to_vec()
    }

    fn request(
        &mut self,
        request: DirectoryRequest,
        _via: &ViaClient,
    ) -> impl Future<Output = Result<DirectoryResponse, TransportError>> + Send {
        let mut state = self.0.state();
        if let DirectoryRequest::FetchRecord { account_id, .. }
        | DirectoryRequest::FetchBundle { account_id, .. } = &request
        {
            state.asked_about.push(*account_id);
        }
        let scripted = match &request {
            DirectoryRequest::FetchRecord {
                kind: RecordKind::DeviceList,
                account_id,
            } => Some((*account_id, Fetch::DeviceList)),
            DirectoryRequest::FetchBundle {
                account_id,
                device_id,
            } => Some((*account_id, Fetch::Bundle(*device_id))),
            _ => None,
        }
        .and_then(|key| state.fetch_answers.get_mut(&key)?.pop_front());
        match scripted {
            Some(FetchAnswer::Silence) => return ready(Err(TransportError::TimedOut)),
            Some(FetchAnswer::NotFound) => {
                return ready(Ok(DirectoryResponse::error(ErrorCode::NotFound)));
            }
            None => {}
        }
        let answer = match request {
            DirectoryRequest::FetchRecord { kind, account_id } => {
                let key = match kind {
                    RecordKind::IdentityDoc => Some(RecordKey::IdentityDoc),
                    RecordKind::DeviceList => Some(RecordKey::DeviceList),
                    RecordKind::Profile => None,
                };
                key.and_then(|key| state.records.get(&(account_id, key)))
                    .map_or_else(
                        || DirectoryResponse::error(ErrorCode::NotFound),
                        |record| DirectoryResponse::FetchRecord {
                            record: record.clone(),
                        },
                    )
            }
            DirectoryRequest::FetchBundle {
                account_id,
                device_id,
            } => match state.bundles.get_mut(&(account_id, device_id)) {
                Some((bundle, prekeys)) => DirectoryResponse::FetchBundle {
                    bundle: Box::new(bundle.clone()),
                    one_time_prekey: prekeys.pop_front(),
                },
                None => DirectoryResponse::error(ErrorCode::NotFound),
            },
            _ => DirectoryResponse::error(ErrorCode::Invalid),
        };
        ready(Ok(answer))
    }
}

/// A class U connection: it answers the registrations and reads nothing.
pub(super) struct NodesOwn(Nodes);

impl OwnMailboxNode for NodesOwn {
    fn register(
        &mut self,
        record: &MailboxRegistration,
        _permit: SendPermit<'_>,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        let mut state = self.0.state();
        state.registered.push(record.version());
        state.registered_mailboxes.push(record.mailbox_id());
        ready(state.register_answers.pop_front().unwrap_or(Ok(())))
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

/// A class N connection for `Put` and the intro queues.
pub(super) struct NodesOutbound(Nodes);

impl OutboundNode for NodesOutbound {
    fn put(
        &mut self,
        mailbox: &MailboxId,
        _blob: Vec<u8>,
        _write_key: &dyn PutSigner,
        _timestamp_ms: u64,
        _permit: PutPermit<'_>,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        let mut state = self.0.state();
        state.puts.push(*mailbox);
        ready(state.put_answers.pop_front().unwrap_or(Ok(())))
    }
}

impl IntroNode for NodesOutbound {
    fn send_intro(
        &mut self,
        device: &RemoteDevice,
        blob: Vec<u8>,
        _permit: SendPermit<'_>,
    ) -> impl Future<Output = Result<(), IntroSendError>> + Send {
        let (account, device_id) = (*device.account_id().as_bytes(), device.device_id().get());
        let mut state = self.0.state();
        let answer = state.intro_answers.pop_front().unwrap_or(Ok(()));
        if answer.is_ok() {
            state.intros.push((account, device_id, blob));
        }
        ready(answer)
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
        _names: &IntroBlobNames,
        _permit: SendPermit<'_>,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        ready(Ok(()))
    }
}

impl DirectoryConnector for Nodes {
    type Node = NodesDirectory;

    fn connect_directory(
        &self,
        address: &str,
    ) -> impl Future<Output = Result<NodesDirectory, TransportError>> + Send {
        let mut state = self.state();
        let silent = state.silent_addresses.iter().any(|held| held == address);
        let refused = silent
            || match &mut state.directory_connections_left {
                Some(0) => true,
                Some(left) => {
                    *left -= 1;
                    false
                }
                None => false,
            };
        drop(state);
        ready(if refused {
            Err(TransportError::TimedOut)
        } else {
            Ok(NodesDirectory(self.clone()))
        })
    }
}

impl NodeConnector for Nodes {
    type Own = NodesOwn;
    type Outbound = NodesOutbound;

    fn connect_own(
        &self,
        _address: &str,
    ) -> impl Future<Output = Result<NodesOwn, TransportError>> + Send {
        ready(if self.state().class_u_down {
            Err(TransportError::TimedOut)
        } else {
            Ok(NodesOwn(self.clone()))
        })
    }

    fn connect_outbound(
        &self,
        address: &str,
    ) -> impl Future<Output = Result<NodesOutbound, TransportError>> + Send {
        let silent = self
            .state()
            .silent_addresses
            .iter()
            .any(|held| held == address);
        ready(if silent {
            Err(TransportError::TimedOut)
        } else {
            Ok(NodesOutbound(self.clone()))
        })
    }
}
