// SPDX-License-Identifier: AGPL-3.0-only
//! The one in-memory network of the unit tests that script nodes: it serves the
//! records and bundles of accounts, takes registrations, `Put`s and intro
//! blobs, answers each as the test scripts it, and remembers every connection
//! and request with the address it went to. Only the transport is a double;
//! the records, bundles, registrations and blobs that pass through it are the
//! real ones.
//!
//! A test keeps its own answer enum (it converts into the `Result` of a
//! `Put` or an intro send) and its own event enum (`Mesh<E>` logs the
//! [`MeshEvent`]s converted into `E` and the test adds its own with
//! [`Mesh::log`]).
//!
//! A record is served for an account at every address, or at one address only
//! ([`Mesh::serve_record_at`]); the own intro queue is one list of blobs
//! ([`Mesh::serve_own_intro`]); a request that is no fetch is counted
//! ([`Mesh::other_requests`]).
//!
//! Every connection that was asked for is remembered with the network it names and whether it
//! proves the account there ([`Mesh::joins`]). A test loses the connections that proved it with
//! [`Mesh::lose_proven_connections`]: they are spent, as those of the real adapter.

use std::{
    collections::{HashMap, HashSet, VecDeque},
    future::{Future, ready},
    sync::{Arc, Mutex, MutexGuard},
};

use pigeon_crypto::{
    account::ACCOUNT_ID_LEN,
    clock::MaybeSend,
    identity_records::{
        device_list::RemoteDevice,
        linking_bundle::{temporary::TemporaryIdentity, verified::VerifiedLinkingBundle},
    },
    mailbox_key::MailboxKey,
    mailbox_registration::MailboxRegistration,
    mailbox_write_proof::PutSigner,
};
use pigeon_proto::directory::{
    DeviceBundle, DirectoryRequest, DirectoryResponse, ErrorCode, OneTimePrekey, RecordKind,
};
use pigeon_proto::{
    mailbox_id::MailboxId,
    mailbox_v1::{
        ErrorCode as MailboxErrorCode, IntroBlobNames, IntroTicket, LinkingBundleBytes,
        MailboxBlobDigests,
    },
};

use crate::{
    error::{IntroSendError, TransportError},
    identifiers::NetworkId,
    port::{
        DirectoryConnector, DirectoryNode, IntroNode, IntroSigner, LinkingConnector, LinkingNode,
        NetworkEntry, NodeConnector, OutboundNode, OwnIntroQueue, OwnMailboxNode, PutPermit,
        SendPermit, ViaClient,
    },
};

/// The peer id a node at `address` proves to a double: the one the address
/// names, or `None` for a text that names none.
pub(crate) fn peer_id_at(address: &str) -> Option<Vec<u8>> {
    let (_, peer_id) = crate::linking_code::check_node_address(address).ok()?;
    Some(peer_id.to_bytes())
}

/// The peer id that every node of the mesh proves.
pub(crate) const NODE_PEER_ID: &[u8] = b"mesh node";

/// The key under which a table of records holds a record of `kind`.
pub(crate) const fn kind_key(kind: RecordKind) -> u8 {
    match kind {
        RecordKind::IdentityDoc => 0,
        RecordKind::DeviceList => 1,
        RecordKind::Profile => 2,
    }
}

/// One directory request the network saw.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Ask {
    /// The `IdentityDoc` of an account.
    Doc([u8; 32]),
    /// The `DeviceList` of an account.
    List([u8; 32]),
    /// The bundle of a device of an account (it spends one one-time prekey).
    Bundle([u8; 32], u8),
}

/// One thing that happened at the network, in order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum MeshEvent {
    /// A node accepted a registration at this version.
    Registered(u64),
    /// A directory request.
    Asked(Ask),
    /// An intro blob was sent to this account and device.
    IntroSent([u8; 32], u8),
}

/// A fetch about one account whose answer a test scripts.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Fetch {
    /// The `DeviceList` of the account.
    DeviceList,
    /// The bundle of one device of the account.
    Bundle(u8),
}

/// The scripted answer to one [`Fetch`].
#[derive(Clone, Copy)]
pub(crate) enum FetchAnswer {
    /// The node does not answer (a time-out, not a refusal).
    Silence,
    /// The node refuses with `NOT_FOUND`.
    NotFound,
}

/// The kind of a connection that a test asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Dialled {
    /// Class U, to the node of the own mailbox.
    Own,
    /// Class N, to the mailboxes and the intro queues of a node.
    Outbound,
    /// Class N, to the directory of a node.
    Directory,
    /// The connection of a linking.
    Linking,
}

/// One connection that was asked for, opened or not.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Join {
    /// What it was opened for.
    pub(crate) dialled: Dialled,
    /// The network it names.
    pub(crate) network: NetworkId,
    /// Whether it proves the account there.
    pub(crate) proves: bool,
    /// The address of the node.
    pub(crate) address: String,
}

/// Whether a connection of class N is still there.
#[derive(Clone, Copy)]
struct Line {
    proved: bool,
    /// How often the test had lost the proven connections when this one was opened.
    losses: usize,
}

/// One `Put` that reached a node, whether or not it was stored.
#[derive(Clone)]
pub(crate) struct PutAttempt {
    /// The address of the node.
    pub(crate) address: String,
    /// The mailbox written to.
    pub(crate) mailbox: MailboxId,
    /// The blob.
    pub(crate) blob: Vec<u8>,
    /// Whether the node stored it.
    pub(crate) stored: bool,
}

/// One intro send that reached a node, whether or not it was stored.
#[derive(Clone)]
pub(crate) struct IntroAttempt {
    /// The address of the node.
    pub(crate) address: String,
    /// The account of the device the blob was for.
    pub(crate) account: [u8; 32],
    /// The id of the device the blob was for.
    pub(crate) device_id: u8,
    /// The key hash of the device the blob was for.
    pub(crate) key: [u8; 32],
    /// The blob.
    pub(crate) blob: Vec<u8>,
    /// Whether the node stored it.
    pub(crate) stored: bool,
}

#[derive(Default)]
struct State {
    /// Ends a test of this crate when a poll never answers.
    #[cfg(test)]
    limit: super::read_limit::ReadLimit,
    records: HashMap<([u8; 32], u8), Vec<u8>>,
    records_at: HashMap<(String, [u8; 32], u8), Vec<u8>>,
    own_intro: Vec<Vec<u8>>,
    other_requests: usize,
    hidden: HashSet<[u8; 32]>,
    bundles: HashMap<([u8; 32], u8), (DeviceBundle, VecDeque<OneTimePrekey>)>,
    asks: Vec<(String, Ask)>,
    fetch_answers: HashMap<([u8; 32], Fetch), VecDeque<FetchAnswer>>,
    register_attempts: Vec<(String, MailboxRegistration)>,
    registrations: Vec<(String, MailboxRegistration)>,
    register_answers: VecDeque<Result<(), TransportError>>,
    puts: Vec<PutAttempt>,
    put_answers: VecDeque<Result<(), TransportError>>,
    put_answers_by_mailbox: HashMap<MailboxId, VecDeque<Result<(), TransportError>>>,
    intros: Vec<IntroAttempt>,
    intro_answers: VecDeque<Result<(), IntroSendError>>,
    own_connections: Vec<String>,
    directory_connections: Vec<String>,
    outbound_connections: Vec<String>,
    class_u_down: bool,
    directory_down: bool,
    directory_connections_left: Option<usize>,
    silent_addresses: Vec<String>,
    joins: Vec<Join>,
    losses: usize,
}

/// The network of a test, shared by its connections and the test. `E` is the
/// event type of the test.
pub(crate) struct Mesh<E = MeshEvent> {
    state: Arc<Mutex<State>>,
    events: Arc<Mutex<Vec<E>>>,
}

impl<E> Clone for Mesh<E> {
    fn clone(&self) -> Self {
        Self {
            state: Arc::clone(&self.state),
            events: Arc::clone(&self.events),
        }
    }
}

impl<E> Default for Mesh<E> {
    fn default() -> Self {
        Self {
            state: Arc::default(),
            events: Arc::default(),
        }
    }
}

impl<E: From<MeshEvent> + Clone> Mesh<E> {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().expect("the mesh lock")
    }

    fn note(&self, event: MeshEvent) {
        self.log(event.into());
    }

    /// Adds `event` to the log.
    pub(crate) fn log(&self, event: E) {
        self.events.lock().expect("the mesh events").push(event);
    }

    /// Everything that happened, in order.
    pub(crate) fn events(&self) -> Vec<E> {
        self.events.lock().expect("the mesh events").clone()
    }

    /// The node serves `bytes` as the record `kind` of `account`.
    pub(crate) fn serve_record(&self, account: [u8; 32], kind: RecordKind, bytes: Vec<u8>) {
        self.state()
            .records
            .insert((account, kind_key(kind)), bytes);
    }

    /// The node at `address` serves `bytes` as the record `kind` of `account`,
    /// whatever the other addresses serve (a hidden account is still served
    /// here).
    pub(crate) fn serve_record_at(
        &self,
        address: &str,
        account: [u8; 32],
        kind: RecordKind,
        bytes: Vec<u8>,
    ) {
        self.state()
            .records_at
            .insert((address.to_owned(), account, kind_key(kind)), bytes);
    }

    /// The node serves `doc` and `list` as the records of `account`.
    pub(crate) fn serve_records(&self, account: [u8; 32], doc: Vec<u8>, list: Vec<u8>) {
        self.serve_record(account, RecordKind::IdentityDoc, doc);
        self.serve_record(account, RecordKind::DeviceList, list);
    }

    /// The node holds no record `kind` of `account` any more: a fetch gets
    /// `NotFound`.
    pub(crate) fn withhold_record(&self, account: [u8; 32], kind: RecordKind) {
        self.state().records.remove(&(account, kind_key(kind)));
    }

    /// The node holds no record of `account`: every fetch is `NotFound`.
    pub(crate) fn hide(&self, account: [u8; 32]) {
        self.state().hidden.insert(account);
    }

    /// The bytes the node serves as the record `kind` of `account`.
    pub(crate) fn record(&self, account: [u8; 32], kind: RecordKind) -> Vec<u8> {
        self.state().records[&(account, kind_key(kind))].clone()
    }

    /// The node serves the bundle of device `device_id` of `account` and the
    /// one-time prekeys of its batch, one per fetch.
    pub(crate) fn serve_bundle(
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
    pub(crate) fn serve_a_bundle_below_the_floor(&self, account: [u8; 32], device_id: u8) {
        if let Some((bundle, _)) = self.state().bundles.get_mut(&(account, device_id)) {
            bundle.kyber_prekey.public_key[0] = 0x05;
        }
    }

    /// The one-time prekeys of device `device_id` of `account` the node still
    /// holds.
    pub(crate) fn one_time_prekeys_left(&self, account: [u8; 32], device_id: u8) -> usize {
        self.state()
            .bundles
            .get(&(account, device_id))
            .map_or(0, |(_, prekeys)| prekeys.len())
    }

    /// The own intro queue holds `blobs`: a read of it returns them, every time
    /// (reading removes nothing).
    pub(crate) fn serve_own_intro(&self, blobs: Vec<Vec<u8>>) {
        self.state().own_intro = blobs;
    }

    /// The next registrations are answered with `answers`, in order; every
    /// registration after them is accepted.
    pub(crate) fn answer_registrations(
        &self,
        answers: impl IntoIterator<Item = Result<(), TransportError>>,
    ) {
        self.state().register_answers.extend(answers);
    }

    /// The next `Put`s are answered with `answers`, in order; every `Put` after
    /// them is stored.
    pub(crate) fn answer_puts(
        &self,
        answers: impl IntoIterator<Item = impl Into<Result<(), TransportError>>>,
    ) {
        let answers = answers.into_iter().map(Into::into);
        self.state().put_answers.extend(answers);
    }

    /// The next `Put`s into `mailbox` are answered with `answers`, one each; a
    /// `Put` after them is stored.
    pub(crate) fn answer_puts_into(
        &self,
        mailbox: [u8; 32],
        answers: impl IntoIterator<Item = impl Into<Result<(), TransportError>>>,
    ) {
        let answers = answers.into_iter().map(Into::into).collect();
        self.state()
            .put_answers_by_mailbox
            .insert(MailboxId::new(mailbox), answers);
    }

    /// The next intro sends are answered with `answers`, in order; every send
    /// after them is stored.
    pub(crate) fn answer_intros(
        &self,
        answers: impl IntoIterator<Item = impl Into<Result<(), IntroSendError>>>,
    ) {
        let answers = answers.into_iter().map(Into::into);
        self.state().intro_answers.extend(answers);
    }

    /// The next `fetch` about `account` is answered with `answer`; the fetches
    /// after it are served as usual.
    pub(crate) fn answer_fetch(&self, account: [u8; 32], fetch: Fetch, answer: FetchAnswer) {
        self.state()
            .fetch_answers
            .entry((account, fetch))
            .or_default()
            .push_back(answer);
    }

    /// No connection of class N or of the directory can be made to `address`:
    /// the node there does not answer.
    pub(crate) fn silence(&self, address: &str) {
        self.state().silent_addresses.push(address.to_owned());
    }

    /// No class U connection can be made: the node does not answer.
    pub(crate) fn take_class_u_down(&self) {
        self.state().class_u_down = true;
    }

    /// Class U connections work again.
    pub(crate) fn bring_class_u_up(&self) {
        self.state().class_u_down = false;
    }

    /// No directory connection can be made: the node does not answer.
    pub(crate) fn take_directory_down(&self) {
        self.state().directory_down = true;
    }

    /// Directory connections work again.
    pub(crate) fn bring_directory_up(&self) {
        self.state().directory_down = false;
    }

    /// After `connections` more directory connections, no directory connection
    /// can be made: the node stops answering.
    pub(crate) fn take_directory_down_after(&self, connections: usize) {
        self.state().directory_connections_left = Some(connections);
    }

    /// Every directory request, with the address it went to, in order.
    pub(crate) fn asks(&self) -> Vec<(String, Ask)> {
        self.state().asks.clone()
    }

    /// How many directory requests asked about `account`, of any kind.
    pub(crate) fn asks_about(&self, account: [u8; 32]) -> usize {
        self.count_asks(|ask| match ask {
            Ask::Doc(asked) | Ask::List(asked) | Ask::Bundle(asked, _) => *asked == account,
        })
    }

    /// The account of every directory request, in order.
    pub(crate) fn accounts_asked_about(&self) -> Vec<[u8; 32]> {
        self.state()
            .asks
            .iter()
            .map(|(_, ask)| match ask {
                Ask::Doc(asked) | Ask::List(asked) | Ask::Bundle(asked, _) => *asked,
            })
            .collect()
    }

    /// How many bundle fetches there were, all devices.
    pub(crate) fn bundle_fetches(&self) -> usize {
        self.count_asks(|ask| matches!(ask, Ask::Bundle(..)))
    }

    /// How many bundle fetches asked for device `device_id` of `account`.
    pub(crate) fn bundle_fetches_of(&self, account: [u8; 32], device_id: u8) -> usize {
        self.count_asks(|ask| *ask == Ask::Bundle(account, device_id))
    }

    /// How many bundle fetches asked for a device with id `device_id`, of any
    /// account.
    pub(crate) fn bundle_fetches_by_device(&self, device_id: u8) -> usize {
        self.count_asks(|ask| matches!(ask, Ask::Bundle(_, asked) if *asked == device_id))
    }

    /// How many directory requests were no fetch (a publish): the mesh answers
    /// them `Invalid` and keeps no record of what they carried.
    pub(crate) fn other_requests(&self) -> usize {
        self.state().other_requests
    }

    fn count_asks(&self, wanted: impl Fn(&Ask) -> bool) -> usize {
        self.state()
            .asks
            .iter()
            .filter(|(_, ask)| wanted(ask))
            .count()
    }

    /// The addresses every directory request went to, without repeats, in
    /// order.
    pub(crate) fn directory_addresses(&self) -> Vec<String> {
        let mut seen: Vec<String> = Vec::new();
        for (address, _) in &self.state().asks {
            if !seen.contains(address) {
                seen.push(address.clone());
            }
        }
        seen
    }

    /// Every registration a node accepted, with the address of the node.
    pub(crate) fn registrations(&self) -> Vec<(String, MailboxRegistration)> {
        self.state().registrations.clone()
    }

    /// The versions of the registrations a node accepted, in order.
    pub(crate) fn registered_versions(&self) -> Vec<u64> {
        self.state()
            .registrations
            .iter()
            .map(|(_, record)| record.version())
            .collect()
    }

    /// Every `Register` a node received, accepted or not, in order.
    pub(crate) fn register_attempts(&self) -> Vec<MailboxRegistration> {
        self.state()
            .register_attempts
            .iter()
            .map(|(_, record)| *record)
            .collect()
    }

    /// The version of every registration a node was sent, accepted or not, in
    /// order.
    pub(crate) fn registrations_sent(&self) -> Vec<u64> {
        self.register_attempts()
            .iter()
            .map(MailboxRegistration::version)
            .collect()
    }

    /// The mailbox of every registration a node was sent, accepted or not, in
    /// order.
    pub(crate) fn registered_mailboxes(&self) -> Vec<MailboxId> {
        self.register_attempts()
            .iter()
            .map(MailboxRegistration::mailbox_id)
            .collect()
    }

    /// The blobs stored in `mailbox`, in order.
    pub(crate) fn stored_in(&self, mailbox: [u8; 32]) -> Vec<Vec<u8>> {
        self.state()
            .puts
            .iter()
            .filter(|put| *put.mailbox.as_bytes() == mailbox && put.stored)
            .map(|put| put.blob.clone())
            .collect()
    }

    /// How many `Put`s into `mailbox` reached a node, stored or not.
    pub(crate) fn put_attempts(&self, mailbox: [u8; 32]) -> usize {
        self.state()
            .puts
            .iter()
            .filter(|put| *put.mailbox.as_bytes() == mailbox)
            .count()
    }

    /// How many `Put`s reached a node in all.
    pub(crate) fn all_put_attempts(&self) -> usize {
        self.state().puts.len()
    }

    /// The mailbox of every `Put` a node was sent, in order.
    pub(crate) fn put_mailboxes(&self) -> Vec<MailboxId> {
        self.state().puts.iter().map(|put| put.mailbox).collect()
    }

    /// The addresses every `Put` went to.
    pub(crate) fn put_addresses(&self) -> Vec<String> {
        self.state()
            .puts
            .iter()
            .map(|put| put.address.clone())
            .collect()
    }

    /// The intro sends a node stored, in order.
    pub(crate) fn stored_intros(&self) -> Vec<IntroAttempt> {
        self.state()
            .intros
            .iter()
            .filter(|intro| intro.stored)
            .cloned()
            .collect()
    }

    /// The account and device of every intro blob a node took, in order.
    pub(crate) fn intro_recipients(&self) -> Vec<([u8; 32], u8)> {
        self.stored_intros()
            .iter()
            .map(|intro| (intro.account, intro.device_id))
            .collect()
    }

    /// The last intro blob a node took for device `device_id` of `account`, if
    /// any.
    pub(crate) fn intro_blob_for(&self, account: [u8; 32], device_id: u8) -> Option<Vec<u8>> {
        self.stored_intros()
            .into_iter()
            .rev()
            .find(|intro| intro.account == account && intro.device_id == device_id)
            .map(|intro| intro.blob)
    }

    /// How many intro sends reached a node, stored or not.
    pub(crate) fn intro_attempts(&self) -> usize {
        self.state().intros.len()
    }

    /// The addresses of every intro send that reached a node, stored or not.
    pub(crate) fn intro_addresses(&self) -> Vec<String> {
        self.state()
            .intros
            .iter()
            .map(|intro| intro.address.clone())
            .collect()
    }

    /// The addresses of the class U connections that were opened.
    pub(crate) fn own_connections(&self) -> Vec<String> {
        self.state().own_connections.clone()
    }

    /// The addresses of the directory connections that were opened.
    pub(crate) fn directory_connections(&self) -> Vec<String> {
        self.state().directory_connections.clone()
    }

    /// Every class U and class N connection that was opened, by address.
    pub(crate) fn node_connection_addresses(&self) -> Vec<String> {
        let state = self.state();
        state
            .own_connections
            .iter()
            .chain(&state.outbound_connections)
            .cloned()
            .collect()
    }

    /// How many class U and class N connections were opened.
    pub(crate) fn node_connections(&self) -> usize {
        self.node_connection_addresses().len()
    }

    /// Every connection that was asked for, in order.
    pub(crate) fn joins(&self) -> Vec<Join> {
        self.state().joins.clone()
    }

    /// Forgets the connections that were asked for.
    pub(crate) fn forget_joins(&self) {
        self.state().joins.clear();
    }

    /// Every open connection that proved the account is lost: a request on it fails, and it does
    /// not dial again.
    pub(crate) fn lose_proven_connections(&self) {
        self.state().losses += 1;
    }

    /// Notes a connection that names no account.
    fn joined(&self, dialled: Dialled, network: &NetworkId, address: &str) {
        #[cfg(test)]
        self.state().limit.restart();
        self.state().joins.push(Join {
            dialled,
            network: network.clone(),
            proves: false,
            address: address.to_owned(),
        });
    }

    /// Notes a connection that names the account, in the network of `entry`.
    fn entered(&self, dialled: Dialled, entry: NetworkEntry<'_>, address: &str) -> Line {
        let network = entry.network();
        let proved = entry.into_signer().is_some();
        let mut state = self.state();
        #[cfg(test)]
        state.limit.restart();
        state.joins.push(Join {
            dialled,
            network,
            proves: proved,
            address: address.to_owned(),
        });
        Line {
            proved,
            losses: state.losses,
        }
    }

    fn is_lost(&self, line: Line) -> bool {
        line.proved && line.losses < self.state().losses
    }

    /// How many connections of any class, the directory's included, were asked
    /// for.
    pub(crate) fn connections(&self) -> usize {
        self.node_connections() + self.state().directory_connections.len()
    }
}

/// A directory connection to the mesh.
pub(crate) struct MeshDirectory<E = MeshEvent> {
    mesh: Mesh<E>,
    address: String,
    line: Line,
}

impl<E: From<MeshEvent> + Clone + Send> DirectoryNode for MeshDirectory<E> {
    fn is_spent(&self) -> bool {
        self.mesh.is_lost(self.line)
    }

    fn node_peer_id(&self) -> Vec<u8> {
        NODE_PEER_ID.to_vec()
    }

    fn request(
        &mut self,
        request: DirectoryRequest,
        _via: &ViaClient,
    ) -> impl Future<Output = Result<DirectoryResponse, TransportError>> + Send {
        if self.is_spent() {
            return ready(Err(TransportError::TimedOut));
        }
        let mut state = self.mesh.state();
        let (ask, fetch) = match &request {
            DirectoryRequest::FetchRecord { kind, account_id } => (
                match kind {
                    RecordKind::IdentityDoc => Ask::Doc(*account_id),
                    _ => Ask::List(*account_id),
                },
                (*kind == RecordKind::DeviceList).then_some(Fetch::DeviceList),
            ),
            DirectoryRequest::FetchBundle {
                account_id,
                device_id,
            } => (
                Ask::Bundle(*account_id, *device_id),
                Some(Fetch::Bundle(*device_id)),
            ),
            _ => {
                state.other_requests += 1;
                return ready(Ok(DirectoryResponse::error(ErrorCode::Invalid)));
            }
        };
        state.asks.push((self.address.clone(), ask.clone()));
        let account = match ask {
            Ask::Doc(account) | Ask::List(account) | Ask::Bundle(account, _) => account,
        };
        let scripted =
            fetch.and_then(|fetch| state.fetch_answers.get_mut(&(account, fetch))?.pop_front());
        let answer = match scripted {
            Some(FetchAnswer::Silence) => Err(TransportError::TimedOut),
            Some(FetchAnswer::NotFound) => Ok(DirectoryResponse::error(ErrorCode::NotFound)),
            None => Ok(match request {
                DirectoryRequest::FetchRecord { kind, account_id } => {
                    let here = (self.address.clone(), account_id, kind_key(kind));
                    let served = state.records_at.get(&here).or_else(|| {
                        state
                            .records
                            .get(&(account_id, kind_key(kind)))
                            .filter(|_| !state.hidden.contains(&account_id))
                    });
                    served.map_or_else(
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
            }),
        };
        drop(state);
        self.mesh.note(MeshEvent::Asked(ask));
        ready(answer)
    }
}

/// A class U connection: it takes the registrations and reads nothing.
pub(crate) struct MeshOwn<E = MeshEvent> {
    mesh: Mesh<E>,
    address: String,
}

#[cfg(test)]
impl<E: From<MeshEvent> + Clone + Send> MeshOwn<E> {
    /// The own mailbox was read, here or at the double of a test that has this one inside.
    pub(crate) fn was_asked(&self) {
        self.mesh.state().limit.restart();
    }
}

impl<E: From<MeshEvent> + Clone + Send> OwnMailboxNode for MeshOwn<E> {
    fn register(
        &mut self,
        record: &MailboxRegistration,
        _permit: SendPermit<'_>,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        let mut state = self.mesh.state();
        state
            .register_attempts
            .push((self.address.clone(), *record));
        let answer = state.register_answers.pop_front().unwrap_or(Ok(()));
        if answer.is_ok() {
            state.registrations.push((self.address.clone(), *record));
        }
        drop(state);
        if answer.is_ok() {
            self.mesh.note(MeshEvent::Registered(record.version()));
        }
        ready(answer)
    }

    fn node_peer_id(&self) -> Option<Vec<u8>> {
        peer_id_at(&self.address)
    }

    fn fetch(
        &mut self,
        _mailbox_key: &MailboxKey,
    ) -> impl Future<Output = Result<Vec<Vec<u8>>, TransportError>> + Send {
        #[cfg(test)]
        self.was_asked();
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

/// A class N connection: it takes the `Put`s and the intro sends, and refuses every linking request.
pub(crate) struct MeshOutbound<E = MeshEvent> {
    mesh: Mesh<E>,
    address: String,
    line: Line,
}

impl<E: From<MeshEvent> + Clone + Send> OutboundNode for MeshOutbound<E> {
    fn put(
        &mut self,
        mailbox: &MailboxId,
        blob: Vec<u8>,
        _write_key: &dyn PutSigner,
        _timestamp_ms: u64,
        _permit: PutPermit<'_>,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        let mut state = self.mesh.state();
        let answer = state
            .put_answers_by_mailbox
            .get_mut(mailbox)
            .and_then(VecDeque::pop_front)
            .or_else(|| state.put_answers.pop_front())
            .unwrap_or(Ok(()));
        state.puts.push(PutAttempt {
            address: self.address.clone(),
            mailbox: *mailbox,
            blob,
            stored: answer.is_ok(),
        });
        ready(answer)
    }
}

impl<E: From<MeshEvent> + Clone + Send> IntroNode for MeshOutbound<E> {
    fn is_spent(&self) -> bool {
        self.mesh.is_lost(self.line)
    }

    fn send_intro(
        &mut self,
        device: &RemoteDevice,
        blob: Vec<u8>,
        _permit: SendPermit<'_>,
    ) -> impl Future<Output = Result<(), IntroSendError>> + Send {
        if self.is_spent() {
            return ready(Err(IntroSendError::Transport(TransportError::TimedOut)));
        }
        let (account, device_id) = (*device.account_id().as_bytes(), device.device_id().get());
        let mut state = self.mesh.state();
        let answer = state.intro_answers.pop_front().unwrap_or(Ok(()));
        state.intros.push(IntroAttempt {
            address: self.address.clone(),
            account,
            device_id,
            key: device.key().device_address_hash(),
            blob,
            stored: answer.is_ok(),
        });
        drop(state);
        self.mesh.note(MeshEvent::IntroSent(account, device_id));
        ready(answer)
    }

    fn read_own_intro(
        &mut self,
        _own: &OwnIntroQueue,
        _signer: IntroSigner<'_>,
    ) -> impl Future<Output = Result<Vec<Vec<u8>>, TransportError>> + Send {
        #[cfg(test)]
        self.mesh.state().limit.restart();
        if self.is_spent() {
            return ready(Err(TransportError::TimedOut));
        }
        ready(Ok(self.mesh.state().own_intro.clone()))
    }

    fn confirm_own_intro(
        &mut self,
        _own: &OwnIntroQueue,
        _names: &IntroBlobNames,
        _signer: IntroSigner<'_>,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        ready(if self.is_spent() {
            Err(TransportError::TimedOut)
        } else {
            Ok(())
        })
    }
}

impl<E: From<MeshEvent> + Clone + Send> DirectoryConnector for Mesh<E> {
    type Node = MeshDirectory<E>;

    fn connect_directory(
        &self,
        entry: NetworkEntry<'_>,
        address: &str,
    ) -> impl Future<Output = Result<MeshDirectory<E>, TransportError>> + Send {
        let line = self.entered(Dialled::Directory, entry, address);
        let mut state = self.state();
        state.directory_connections.push(address.to_owned());
        let silent = state.silent_addresses.iter().any(|held| held == address);
        let refused = state.directory_down
            || silent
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
            Ok(MeshDirectory {
                mesh: self.clone(),
                address: address.to_owned(),
                line,
            })
        })
    }
}

impl<E: From<MeshEvent> + Clone + Send> NodeConnector for Mesh<E> {
    type Own = MeshOwn<E>;
    type Outbound = MeshOutbound<E>;

    fn connect_own(
        &self,
        network: &NetworkId,
        address: &str,
    ) -> impl Future<Output = Result<MeshOwn<E>, TransportError>> + Send {
        self.joined(Dialled::Own, network, address);
        let mut state = self.state();
        state.own_connections.push(address.to_owned());
        let refused = state.class_u_down;
        drop(state);
        ready(if refused {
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
        entry: NetworkEntry<'_>,
        address: &str,
    ) -> impl Future<Output = Result<MeshOutbound<E>, TransportError>> + Send {
        let line = self.entered(Dialled::Outbound, entry, address);
        let mut state = self.state();
        state.outbound_connections.push(address.to_owned());
        let silent = state.silent_addresses.iter().any(|held| held == address);
        drop(state);
        ready(if silent {
            Err(TransportError::TimedOut)
        } else {
            Ok(MeshOutbound {
                mesh: self.clone(),
                address: address.to_owned(),
                line,
            })
        })
    }
}

/// The refusal a node gives to a linking request that it does not serve.
fn refused<T>() -> std::future::Ready<Result<T, TransportError>> {
    ready(Err(TransportError::Rejected(MailboxErrorCode::Denied)))
}

/// No node of the mesh serves a linking code: a class N connection answers each of these requests
/// with the refusal of [`refused`].
impl<E: From<MeshEvent> + Clone + Send> LinkingNode for MeshOutbound<E> {
    fn node_peer_id(&self) -> Vec<u8> {
        NODE_PEER_ID.to_vec()
    }

    fn publish_linking_bundle(
        &mut self,
        _bundle: &VerifiedLinkingBundle,
    ) -> impl Future<Output = Result<(), TransportError>> + MaybeSend {
        refused()
    }

    fn fetch_linking_bundle(
        &mut self,
        _account_id: &[u8; ACCOUNT_ID_LEN],
    ) -> impl Future<Output = Result<LinkingBundleBytes, TransportError>> + MaybeSend {
        refused()
    }

    fn close_linking(
        &mut self,
        _identity: &TemporaryIdentity,
    ) -> impl Future<Output = Result<(), TransportError>> + MaybeSend {
        refused()
    }

    fn reserve_linking_intro(
        &mut self,
        _bundle: &VerifiedLinkingBundle,
        _permit: SendPermit<'_>,
    ) -> impl Future<Output = Result<IntroTicket, TransportError>> + MaybeSend {
        refused()
    }

    fn put_linking_intro(
        &mut self,
        _bundle: &VerifiedLinkingBundle,
        _ticket: IntroTicket,
        _blob: Vec<u8>,
        _permit: SendPermit<'_>,
    ) -> impl Future<Output = Result<(), TransportError>> + MaybeSend {
        refused()
    }

    fn read_linking_intro(
        &mut self,
        _identity: &TemporaryIdentity,
    ) -> impl Future<Output = Result<Vec<Vec<u8>>, TransportError>> + MaybeSend {
        refused()
    }

    fn confirm_linking_intro(
        &mut self,
        _identity: &TemporaryIdentity,
        _names: &IntroBlobNames,
    ) -> impl Future<Output = Result<(), TransportError>> + MaybeSend {
        refused()
    }
}

/// The mesh refuses every linking connection: a handle opened on it can start, and a command that
/// dials a linking code is answered with a refusal.
impl<E: From<MeshEvent> + Clone + Send> LinkingConnector for Mesh<E> {
    type Node = MeshOutbound<E>;

    fn connect_linking(
        &self,
        network: &NetworkId,
        address: &str,
    ) -> impl Future<Output = Result<MeshOutbound<E>, TransportError>> + MaybeSend {
        self.joined(Dialled::Linking, network, address);
        refused()
    }
}

#[cfg(test)]
mod tests;
