// SPDX-License-Identifier: AGPL-3.0-only
//! The doubles of the unit tests of the new device: a node set that cannot be
//! reached and a drafter that counts how often it was asked. Everything after
//! the reply (keys, registration, wait) runs against real nodes in
//! `tests/it/linking_new_device.rs`.

use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

use pigeon_net::directory::{DirectoryRequest, DirectoryResponse};
use pigeon_proto::mailbox::MailboxId;

use super::super::{DeviceDraft, DeviceDrafter, DraftError, ProvisionedSeed};
use crate::{
    error::TransportError,
    port::{DirectoryConnector, DirectoryNode, NodeConnector, OutboundNode, OwnMailboxNode},
};
use pigeon_crypto::{
    mailbox_key::MailboxKey, mailbox_registration::MailboxRegistration,
    mailbox_write_proof::PutSigner,
};

/// Node connectors that never connect and count the tries.
#[derive(Default)]
pub(super) struct NoNodes {
    connections: Arc<AtomicUsize>,
    own_connections: Arc<AtomicUsize>,
}

impl NoNodes {
    /// How many connections were tried.
    pub(super) fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }

    /// How many of them were class U connections (the device's own node).
    pub(super) fn own_connections(&self) -> usize {
        self.own_connections.load(Ordering::SeqCst)
    }

    fn refuse(&self) -> TransportError {
        self.connections.fetch_add(1, Ordering::SeqCst);
        TransportError::Connect("the scripted node set cannot be reached".to_owned())
    }
}

/// A class U connection that never exists.
pub(super) struct NoOwn;

impl OwnMailboxNode for NoOwn {
    async fn register(
        &mut self,
        _record: &MailboxRegistration,
        _permit: crate::port::SendPermit<'_>,
    ) -> Result<(), TransportError> {
        Err(TransportError::TimedOut)
    }

    async fn fetch(&mut self, _mailbox_key: &MailboxKey) -> Result<Vec<Vec<u8>>, TransportError> {
        Err(TransportError::TimedOut)
    }

    async fn confirm(
        &mut self,
        _mailbox_key: &MailboxKey,
        _confirm_ts_ms: u64,
        _digests: &pigeon_proto::mailbox_v1::MailboxBlobDigests,
    ) -> Result<(), TransportError> {
        Err(TransportError::TimedOut)
    }
}

/// A class N connection that never exists.
pub(super) struct NoOutbound;

impl OutboundNode for NoOutbound {
    async fn put(
        &mut self,
        _mailbox: &MailboxId,
        _blob: Vec<u8>,
        _write_key: &dyn PutSigner,
        _timestamp_ms: u64,
        _permit: crate::port::PutPermit<'_>,
    ) -> Result<(), TransportError> {
        Err(TransportError::TimedOut)
    }
}

crate::port::impl_no_intro_queue!(NoOutbound);

/// A directory connection that never exists.
pub(super) struct NoDirectory;

impl DirectoryNode for NoDirectory {
    fn node_peer_id(&self) -> Vec<u8> {
        Vec::new()
    }

    async fn request(
        &mut self,
        _request: DirectoryRequest,
        _via: &crate::port::ViaClient,
    ) -> Result<DirectoryResponse, TransportError> {
        Err(TransportError::TimedOut)
    }
}

impl NodeConnector for NoNodes {
    type Own = NoOwn;
    type Outbound = NoOutbound;

    async fn connect_own(&self, _address: &str) -> Result<NoOwn, TransportError> {
        self.own_connections.fetch_add(1, Ordering::SeqCst);
        Err(self.refuse())
    }

    async fn connect_outbound(&self, _address: &str) -> Result<NoOutbound, TransportError> {
        Err(self.refuse())
    }
}

impl DirectoryConnector for NoNodes {
    type Node = NoDirectory;

    async fn connect_directory(&self, _address: &str) -> Result<NoDirectory, TransportError> {
        Err(self.refuse())
    }
}

/// A drafter that counts how often it was asked for keys and never makes any:
/// the unit tests use it to show that a refusal happens before any key exists.
#[derive(Default)]
pub(super) struct CountingDrafter {
    drafts: AtomicUsize,
}

impl CountingDrafter {
    /// How many times keys were asked for.
    pub(super) fn drafts(&self) -> usize {
        self.drafts.load(Ordering::SeqCst)
    }
}

impl DeviceDrafter for CountingDrafter {
    fn draft(&self, _seed: &ProvisionedSeed<'_>) -> Result<Box<dyn DeviceDraft>, DraftError> {
        self.drafts.fetch_add(1, Ordering::SeqCst);
        Err(DraftError)
    }
}
