// SPDX-License-Identifier: AGPL-3.0-only
//! An in-memory network of nodes for the `sdk` tests. The nodes are stand-ins
//! that keep registrations and blobs in maps, but every proof they check is the
//! real one: they verify registration records, read proofs and write proofs
//! with `pigeon-crypto`, the way the real node does, and they answer `DENIED`
//! to every refusal (ADR 0021 section 2.3). The real node is exercised by
//! `tests/node_wire.rs` of `pigeon-libp2p-client`.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions.
#![allow(clippy::unwrap_used, clippy::expect_used, dead_code)]
#![expect(
    clippy::unused_async_trait_impl,
    reason = "the in-memory stand-ins implement async trait methods with nothing to await"
)]

use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

use super::read_limit::ReadLimit;
use libp2p_identity::PeerId;
use pigeon_crypto::{
    identity_records::device_list::RemoteDevice,
    mailbox_confirm_proof::MailboxConfirmProof,
    mailbox_key::MailboxKey,
    mailbox_read_proof::MailboxReadProof,
    mailbox_registration::{MailboxRegistration, VersionFloor},
    mailbox_write_proof::{BlobDigest, MailboxWriteProof, PutSigner},
};
use pigeon_proto::{
    challenge::ChallengeNonce,
    mailbox_id::MailboxId,
    mailbox_v1::{ErrorCode, IntroBlobNames, MailboxBlobDigests, limits::MAX_GET_BLOBS},
};
use pigeon_sdk::{
    error::{IntroSendError, TransportError},
    port::{
        DirectoryConnector, DirectoryNode, IntroNode, NodeConnector, OutboundNode, OwnIntroQueue,
        OwnMailboxNode, ViaClient,
    },
};

/// The connection class a request travelled on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    /// Own mailbox requests (ADR 0021 section 2.13, class U).
    Own,
    /// Requests into another party's mailbox (class N).
    Outbound,
}

/// One request a node served, with where it came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Served {
    /// The node address the connection was opened to.
    pub address: String,
    /// The connection, numbered in the order they were opened.
    pub connection: usize,
    /// The class of the connection.
    pub class: Class,
    /// `register`, `fetch`, `confirm`, `put`, `send_intro`, `read_intro` or
    /// `confirm_intro`.
    pub request: &'static str,
}

#[derive(Default)]
struct Node {
    registered: HashMap<MailboxId, MailboxRegistration>,
    /// The highest version of a removed registration (ADR 0021 section 2.3).
    tombstones: HashMap<MailboxId, u64>,
    blobs: HashMap<MailboxId, Vec<Vec<u8>>>,
    /// The intro queues, by account and device id.
    intro: HashMap<([u8; 32], u8), Vec<Vec<u8>>>,
    /// The timestamp each stored blob arrived with.
    timestamps: Vec<u64>,
    /// `Some(code)`: refuse every `register` with this code.
    refuse_registrations_with: Option<ErrorCode>,
    /// Refuse every intro ticket.
    refuses_intro: bool,
}

#[derive(Default)]
struct State {
    /// Ends the test when a poll never answers.
    limit: ReadLimit,
    nodes: HashMap<String, Node>,
    served: Vec<Served>,
    connections: usize,
}

/// The nodes of a test, by address.
#[derive(Clone, Default)]
pub struct FakeNetwork(Arc<Mutex<State>>);

impl FakeNetwork {
    /// The requests served so far.
    pub fn served(&self) -> Vec<Served> {
        self.0.lock().unwrap().served.clone()
    }

    /// The registration `address` holds for `mailbox`.
    pub fn registration(&self, address: &str, mailbox: &MailboxId) -> Option<MailboxRegistration> {
        let state = self.0.lock().unwrap();
        state.nodes.get(address)?.registered.get(mailbox).copied()
    }

    /// Makes the node keep a tombstone of `highest_version` for `mailbox`,
    /// without a registration (a removed one).
    pub fn plant_tombstone(&self, address: &str, mailbox: &MailboxId, highest_version: u64) {
        let mut state = self.0.lock().unwrap();
        state
            .nodes
            .entry(address.to_owned())
            .or_default()
            .tombstones
            .insert(*mailbox, highest_version);
    }

    /// Makes the node answer every `register` with `code`.
    pub fn refuse_registrations(&self, address: &str, code: ErrorCode) {
        let mut state = self.0.lock().unwrap();
        state
            .nodes
            .entry(address.to_owned())
            .or_default()
            .refuse_registrations_with = Some(code);
    }

    /// The blobs `address` holds, all mailboxes together.
    pub fn stored(&self, address: &str) -> Vec<Vec<u8>> {
        let state = self.0.lock().unwrap();
        state
            .nodes
            .get(address)
            .map(|node| node.blobs.values().flatten().cloned().collect())
            .unwrap_or_default()
    }

    /// The timestamps of the stored blobs, in the order they arrived.
    pub fn write_timestamps(&self, address: &str) -> Vec<u64> {
        let state = self.0.lock().unwrap();
        state
            .nodes
            .get(address)
            .map(|node| node.timestamps.clone())
            .unwrap_or_default()
    }

    /// The blobs the intro queue of device `device` of `account` holds at
    /// `address`.
    pub fn intro_queue(&self, address: &str, account: [u8; 32], device: u8) -> Vec<Vec<u8>> {
        let state = self.0.lock().unwrap();
        state
            .nodes
            .get(address)
            .and_then(|node| node.intro.get(&(account, device)).cloned())
            .unwrap_or_default()
    }

    /// Makes the node at `address` refuse every intro ticket, as a node that
    /// does not serve the device does.
    pub fn refuse_intro(&self, address: &str) {
        let mut state = self.0.lock().unwrap();
        state
            .nodes
            .entry(address.to_owned())
            .or_default()
            .refuses_intro = true;
    }

    /// Puts a blob into a mailbox without a proof, as a replica or a bug would.
    pub fn put_raw(&self, address: &str, mailbox: MailboxId, blob: Vec<u8>) {
        let mut state = self.0.lock().unwrap();
        state
            .nodes
            .entry(address.to_owned())
            .or_default()
            .blobs
            .entry(mailbox)
            .or_default()
            .push(blob);
    }

    fn open(&self, address: &str, class: Class) -> Link {
        let mut state = self.0.lock().unwrap();
        state.connections += 1;
        Link {
            network: self.clone(),
            address: address.to_owned(),
            connection: state.connections,
            class,
        }
    }
}

/// One open connection.
///
/// Stays a hand double: it is the stand-in of the libp2p transport, a node per
/// address with its own state, not a directory node a `Mesh` serves.
pub struct Link {
    network: FakeNetwork,
    address: String,
    connection: usize,
    class: Class,
}

impl Link {
    fn with_node<T>(&self, request: &'static str, work: impl FnOnce(&mut Node) -> T) -> T {
        let mut state = self.network.0.lock().unwrap();
        state.limit.restart();
        state.served.push(Served {
            address: self.address.clone(),
            connection: self.connection,
            class: self.class,
            request,
        });
        work(state.nodes.entry(self.address.clone()).or_default())
    }

    /// The peer id this fake node proves, bound into read proofs: the one its
    /// address names, else a text of its own.
    fn node_peer_id(&self) -> Vec<u8> {
        let named = self.address.rsplit_once("/p2p/");
        named
            .and_then(|(_, peer_id)| peer_id.parse::<PeerId>().ok())
            .map_or_else(
                || format!("fake-node-peer-{}", self.address).into_bytes(),
                PeerId::to_bytes,
            )
    }
}

fn denied() -> TransportError {
    TransportError::Rejected(ErrorCode::Denied)
}

impl NodeConnector for FakeNetwork {
    type Own = Link;
    type Outbound = Link;

    async fn connect_own(
        &self,
        _network: &pigeon_sdk::NetworkId,
        address: &str,
    ) -> Result<Link, TransportError> {
        Ok(self.open(address, Class::Own))
    }

    async fn connect_outbound(
        &self,
        _entry: pigeon_sdk::port::NetworkEntry<'_>,
        address: &str,
    ) -> Result<Link, TransportError> {
        Ok(self.open(address, Class::Outbound))
    }
}

impl OwnMailboxNode for Link {
    async fn register(
        &mut self,
        record: &MailboxRegistration,
        _permit: pigeon_sdk::port::SendPermit<'_>,
    ) -> Result<(), TransportError> {
        assert_eq!(self.class, Class::Own, "register on a class N connection");
        self.with_node("register", |node| {
            if let Some(code) = node.refuse_registrations_with {
                return Err(TransportError::Rejected(code));
            }
            let id = record.mailbox_id();
            let floor = match (node.registered.get(&id), node.tombstones.get(&id)) {
                (Some(held), _) => VersionFloor::Held(held),
                (None, Some(highest_version)) => VersionFloor::Tombstone {
                    highest_version: *highest_version,
                },
                (None, None) => VersionFloor::Unset,
            };
            record.verify(&floor).map_err(|_| denied())?;
            node.registered.insert(id, *record);
            Ok(())
        })
    }

    fn node_peer_id(&self) -> Option<Vec<u8>> {
        Some(Self::node_peer_id(self))
    }

    async fn fetch(&mut self, mailbox_key: &MailboxKey) -> Result<Vec<Vec<u8>>, TransportError> {
        assert_eq!(self.class, Class::Own, "fetch on a class N connection");
        let peer = self.node_peer_id();
        self.with_node("fetch", |node| {
            let id = mailbox_key.public_key().unwrap().mailbox_id();
            let nonce = next_nonce();
            let proof = MailboxReadProof::sign(mailbox_key, &peer, &nonce).unwrap();
            let held = node.registered.get(&id).ok_or_else(denied)?;
            proof
                .verify(held.mailbox_public_key(), &peer, &nonce)
                .map_err(|_| denied())?;
            // One page: the real node ends an answer at 64 blobs, and deletes
            // only what a confirm names.
            Ok(page_of(node.blobs.get(&id)))
        })
    }

    async fn confirm(
        &mut self,
        mailbox_key: &MailboxKey,
        confirm_ts_ms: u64,
        digests: &MailboxBlobDigests,
    ) -> Result<(), TransportError> {
        assert_eq!(self.class, Class::Own, "confirm on a class N connection");
        self.with_node("confirm", |node| {
            let id = mailbox_key.public_key().unwrap().mailbox_id();
            let proof = MailboxConfirmProof::sign(mailbox_key, confirm_ts_ms, digests).unwrap();
            let held = node.registered.get(&id).ok_or_else(denied)?;
            proof
                .verify(held.mailbox_public_key(), confirm_ts_ms, digests)
                .map_err(|_| denied())?;
            if let Some(blobs) = node.blobs.get_mut(&id) {
                blobs.retain(|blob| !names_digest(digests, blob));
            }
            Ok(())
        })
    }
}

/// The first page of an answer: at most `MAX_GET_BLOBS` blobs, oldest first.
fn page_of(blobs: Option<&Vec<Vec<u8>>>) -> Vec<Vec<u8>> {
    blobs
        .map(|held| held.iter().take(MAX_GET_BLOBS).cloned().collect())
        .unwrap_or_default()
}

/// Whether `digests` names `blob`.
fn names_digest(digests: &MailboxBlobDigests, blob: &[u8]) -> bool {
    let digest = BlobDigest::of(blob);
    digests
        .as_slice()
        .iter()
        .any(|named| named.as_bytes() == digest.as_bytes())
}

impl OutboundNode for Link {
    async fn put(
        &mut self,
        mailbox: &MailboxId,
        blob: Vec<u8>,
        write_key: &dyn PutSigner,
        timestamp_ms: u64,
        _permit: pigeon_sdk::port::PutPermit<'_>,
    ) -> Result<(), TransportError> {
        assert_eq!(self.class, Class::Outbound, "put on a class U connection");
        self.with_node("put", |node| {
            let proof = MailboxWriteProof::sign(write_key, mailbox, timestamp_ms, &blob).unwrap();
            let held = node.registered.get(mailbox).ok_or_else(denied)?;
            proof
                .verify(held.write_public_key(), mailbox, &BlobDigest::of(&blob))
                .map_err(|_| denied())?;
            node.blobs.entry(*mailbox).or_default().push(blob);
            node.timestamps.push(timestamp_ms);
            Ok(())
        })
    }
}

impl IntroNode for Link {
    async fn send_intro(
        &mut self,
        device: &RemoteDevice,
        blob: Vec<u8>,
        _permit: pigeon_sdk::port::SendPermit<'_>,
    ) -> Result<(), IntroSendError> {
        assert_eq!(self.class, Class::Outbound, "intro on a class U connection");
        self.with_node("send_intro", |node| {
            if node.refuses_intro {
                return Err(IntroSendError::TicketRefused);
            }
            node.intro
                .entry((*device.account_id().as_bytes(), device.device_id().get()))
                .or_default()
                .push(blob);
            Ok(())
        })
    }

    async fn read_own_intro(
        &mut self,
        own: &OwnIntroQueue,
        _signer: pigeon_sdk::port::IntroSigner<'_>,
    ) -> Result<Vec<Vec<u8>>, TransportError> {
        assert_eq!(
            self.class,
            Class::Outbound,
            "intro read on a class U connection"
        );
        let key = (*own.account_id().as_bytes(), own.device_id().get());
        Ok(self.with_node("read_intro", |node| page_of(node.intro.get(&key))))
    }

    async fn confirm_own_intro(
        &mut self,
        own: &OwnIntroQueue,
        names: &IntroBlobNames,
        _signer: pigeon_sdk::port::IntroSigner<'_>,
    ) -> Result<(), TransportError> {
        assert_eq!(
            self.class,
            Class::Outbound,
            "intro confirm on a class U connection"
        );
        let key = (*own.account_id().as_bytes(), own.device_id().get());
        self.with_node("confirm_intro", |node| {
            if let Some(blobs) = node.intro.get_mut(&key) {
                blobs.retain(|blob| {
                    let digest = BlobDigest::of(blob);
                    !names
                        .as_slice()
                        .iter()
                        .any(|name| name.as_bytes() == digest.as_bytes())
                });
            }
            Ok(())
        })
    }
}

/// The directory of the stand-in nodes: none. The tests that need one use the
/// real node (`tests/it/send.rs` of `pigeon-libp2p-client`).
///
/// Stays a hand double: it answers every request with a timeout, as
/// `scripted::NoDirectoryNode` does, which this separate test crate cannot see.
pub struct NoDirectory;

impl DirectoryNode for NoDirectory {
    fn node_peer_id(&self) -> Vec<u8> {
        Vec::new()
    }

    async fn request(
        &mut self,
        _request: pigeon_proto::directory::DirectoryRequest,
        _via: &ViaClient,
    ) -> Result<pigeon_proto::directory::DirectoryResponse, TransportError> {
        Err(TransportError::TimedOut)
    }
}

impl DirectoryConnector for FakeNetwork {
    type Node = NoDirectory;

    async fn connect_directory(
        &self,
        _entry: pigeon_sdk::port::NetworkEntry<'_>,
        _address: &str,
    ) -> Result<NoDirectory, TransportError> {
        Ok(NoDirectory)
    }
}

/// A nonce the stand-in node issues for one fetch: deterministic and distinct
/// per fetch (a process-wide counter in the first eight bytes), as a node's
/// nonce is one-time. A stand-in needs no randomness from the system generator.
fn next_nonce() -> ChallengeNonce {
    static ISSUED: AtomicU64 = AtomicU64::new(1);
    let mut bytes = [0u8; 32];
    bytes[..8].copy_from_slice(&ISSUED.fetch_add(1, Ordering::Relaxed).to_le_bytes());
    ChallengeNonce::new(bytes)
}
