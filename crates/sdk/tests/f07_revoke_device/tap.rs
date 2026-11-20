// SPDX-License-Identifier: AGPL-3.0-only
//! The real libp2p connector of the scene with a log (a tap): every request a
//! device puts on the wire is counted for that device, every `Put` is recorded
//! with the answer the node gave, and the version byte of every blob a device
//! sends is kept. It sends everything to the real node; the one thing it may do
//! otherwise is to keep the `Put`s of one device back (`Wire::hold_puts`), so
//! that a message sealed before a revocation reaches the node late.
//!
//! Source of every value: the answer of the node as the connector got it (the
//! tap never invents or maps one), the request counter of this connector, the
//! first byte of the blob the product sealed.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111).
#![allow(clippy::unwrap_used, clippy::expect_used, dead_code)]

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, Mutex},
};

use pigeon_crypto::{
    identity_records::device_list::RemoteDevice, mailbox_key::MailboxKey,
    mailbox_registration::MailboxRegistration, mailbox_write_proof::PutSigner,
};
use pigeon_net::directory::{DirectoryRequest, DirectoryResponse};
use pigeon_proto::{
    mailbox_id::MailboxId,
    mailbox_v1::{IntroBlobNames, MailboxBlobDigests},
};
use pigeon_sdk::{
    Libp2pConnector,
    error::{IntroSendError, TransportError},
    libp2p_node::{ClassN, ClassU, Libp2pNode},
    port::{
        DirectoryConnector, DirectoryNode, IntroNode, NodeConnector, OutboundNode, OwnIntroQueue,
        OwnMailboxNode, PutPermit, SendPermit, ViaClient,
    },
};

use super::Party;

/// Who a connector belongs to: one device of the flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Actor {
    /// The first device of the account A.
    First,
    /// The device that gets revoked.
    Second,
    /// The remaining sibling of the three-device case.
    Third,
    /// The accepted contact B.
    Contact,
}

impl Actor {
    /// The account the actor belongs to.
    pub const fn party(self) -> Party {
        match self {
            Self::First | Self::Second | Self::Third => Party::A,
            Self::Contact => Party::B,
        }
    }
}

/// One `Put` a connector sent and the answer of the node.
#[derive(Debug, Clone)]
pub struct PutRecord {
    /// Who sent it.
    pub actor: Actor,
    /// The mailbox it went to.
    pub mailbox: MailboxId,
    /// The answer of the node.
    pub result: Result<(), TransportError>,
}

/// One `Put` that was kept back instead of being sent.
#[derive(Debug, Clone)]
pub struct HeldPut {
    /// The mailbox it was meant for.
    pub mailbox: MailboxId,
    /// The sealed blob.
    pub blob: Vec<u8>,
}

#[derive(Default)]
struct WireLog {
    requests: BTreeMap<Actor, usize>,
    versions: BTreeMap<Party, BTreeSet<u8>>,
    puts: Vec<PutRecord>,
    holding: BTreeSet<Actor>,
    held: BTreeMap<Actor, Vec<HeldPut>>,
}

/// What every tap of the scene wrote down. Clones share the log.
#[derive(Clone, Default)]
pub struct Wire(Arc<Mutex<WireLog>>);

impl Wire {
    /// The connector of `actor`.
    pub fn tap(&self, actor: Actor) -> Tap {
        Tap {
            actor,
            wire: self.clone(),
        }
    }

    fn log(&self) -> std::sync::MutexGuard<'_, WireLog> {
        self.0.lock().unwrap()
    }

    /// How many requests `actor` put on the wire since the last reset.
    pub fn requests(&self, actor: Actor) -> usize {
        self.log().requests.get(&actor).copied().unwrap_or(0)
    }

    /// Starts the count of `actor` again.
    pub fn reset_requests(&self, actor: Actor) {
        self.log().requests.remove(&actor);
    }

    /// From now on the `Put`s of `actor` are kept back and answered as stored.
    pub fn hold_puts(&self, actor: Actor) {
        self.log().holding.insert(actor);
    }

    /// From now on the `Put`s of `actor` go to the node again.
    pub fn release_puts(&self, actor: Actor) {
        self.log().holding.remove(&actor);
    }

    /// The `Put`s of `actor` that were kept back, oldest first.
    pub fn held_puts(&self, actor: Actor) -> Vec<HeldPut> {
        self.log().held.get(&actor).cloned().unwrap_or_default()
    }

    /// The answers of the nodes to every `Put` of `actor` into `mailbox`, oldest
    /// first.
    pub fn answers_to_puts(
        &self,
        actor: Actor,
        mailbox: &MailboxId,
    ) -> Vec<Result<(), TransportError>> {
        self.log()
            .puts
            .iter()
            .filter(|put| put.actor == actor && put.mailbox == *mailbox)
            .map(|put| put.result.clone())
            .collect()
    }

    /// Every envelope version byte the devices of `party` sent in a blob.
    pub fn versions_sent(&self, party: Party) -> Vec<u8> {
        self.log()
            .versions
            .get(&party)
            .map(|seen| seen.iter().copied().collect())
            .unwrap_or_default()
    }

    fn count(&self, actor: Actor) {
        *self.log().requests.entry(actor).or_insert(0) += 1;
    }

    fn sent_blob(&self, actor: Actor, blob: &[u8]) {
        if let Some(version) = blob.first() {
            self.log()
                .versions
                .entry(actor.party())
                .or_default()
                .insert(*version);
        }
    }
}

/// The connector of one device: the real one, with the log of the scene.
#[derive(Clone)]
pub struct Tap {
    actor: Actor,
    wire: Wire,
}

impl NodeConnector for Tap {
    type Own = TapOwn;
    type Outbound = TapOutbound;

    async fn connect_own(&self, address: &str) -> Result<TapOwn, TransportError> {
        self.wire.count(self.actor);
        Ok(TapOwn {
            node: Libp2pConnector.connect_own(address).await?,
            tap: self.clone(),
        })
    }

    async fn connect_outbound(&self, address: &str) -> Result<TapOutbound, TransportError> {
        self.wire.count(self.actor);
        Ok(TapOutbound {
            node: Libp2pConnector.connect_outbound(address).await?,
            tap: self.clone(),
        })
    }
}

impl DirectoryConnector for Tap {
    type Node = TapDirectory;

    async fn connect_directory(&self, address: &str) -> Result<TapDirectory, TransportError> {
        self.wire.count(self.actor);
        Ok(TapDirectory {
            node: Libp2pConnector.connect_directory(address).await?,
            tap: self.clone(),
        })
    }
}

/// A class U connection that counts its requests.
pub struct TapOwn {
    node: Libp2pNode<ClassU>,
    tap: Tap,
}

impl OwnMailboxNode for TapOwn {
    async fn register(
        &mut self,
        record: &MailboxRegistration,
        permit: SendPermit<'_>,
    ) -> Result<(), TransportError> {
        self.tap.wire.count(self.tap.actor);
        self.node.register(record, permit).await
    }

    async fn fetch(&mut self, mailbox_key: &MailboxKey) -> Result<Vec<Vec<u8>>, TransportError> {
        self.tap.wire.count(self.tap.actor);
        self.node.fetch(mailbox_key).await
    }

    async fn confirm(
        &mut self,
        mailbox_key: &MailboxKey,
        confirm_ts_ms: u64,
        digests: &MailboxBlobDigests,
    ) -> Result<(), TransportError> {
        self.tap.wire.count(self.tap.actor);
        self.node.confirm(mailbox_key, confirm_ts_ms, digests).await
    }
}

/// A class N connection that counts its requests and records its `Put`s.
pub struct TapOutbound {
    node: Libp2pNode<ClassN>,
    tap: Tap,
}

impl OutboundNode for TapOutbound {
    async fn put(
        &mut self,
        mailbox: &MailboxId,
        blob: Vec<u8>,
        write_key: &dyn PutSigner,
        timestamp_ms: u64,
        permit: PutPermit<'_>,
    ) -> Result<(), TransportError> {
        let (wire, actor) = (&self.tap.wire, self.tap.actor);
        wire.count(actor);
        wire.sent_blob(actor, &blob);
        {
            let mut log = wire.log();
            if log.holding.contains(&actor) {
                let held = HeldPut {
                    mailbox: *mailbox,
                    blob,
                };
                log.held.entry(actor).or_default().push(held);
                return Ok(());
            }
        }
        let result = self
            .node
            .put(mailbox, blob, write_key, timestamp_ms, permit)
            .await;
        wire.log().puts.push(PutRecord {
            actor,
            mailbox: *mailbox,
            result: result.clone(),
        });
        result
    }
}

impl IntroNode for TapOutbound {
    async fn send_intro(
        &mut self,
        device: &RemoteDevice,
        blob: Vec<u8>,
        permit: SendPermit<'_>,
    ) -> Result<(), IntroSendError> {
        self.tap.wire.count(self.tap.actor);
        self.tap.wire.sent_blob(self.tap.actor, &blob);
        self.node.send_intro(device, blob, permit).await
    }

    async fn read_own_intro(
        &mut self,
        own: &OwnIntroQueue<'_>,
        permit: SendPermit<'_>,
    ) -> Result<Vec<Vec<u8>>, TransportError> {
        self.tap.wire.count(self.tap.actor);
        self.node.read_own_intro(own, permit).await
    }

    async fn confirm_own_intro(
        &mut self,
        own: &OwnIntroQueue<'_>,
        names: &IntroBlobNames,
        permit: SendPermit<'_>,
    ) -> Result<(), TransportError> {
        self.tap.wire.count(self.tap.actor);
        self.node.confirm_own_intro(own, names, permit).await
    }
}

/// A directory connection that counts its requests.
pub struct TapDirectory {
    node: <Libp2pConnector as DirectoryConnector>::Node,
    tap: Tap,
}

impl DirectoryNode for TapDirectory {
    fn node_peer_id(&self) -> Vec<u8> {
        self.node.node_peer_id()
    }

    async fn request(
        &mut self,
        request: DirectoryRequest,
        via: &ViaClient,
    ) -> Result<DirectoryResponse, TransportError> {
        self.tap.wire.count(self.tap.actor);
        self.node.request(request, via).await
    }
}
