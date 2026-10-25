// SPDX-License-Identifier: AGPL-3.0-only
//! What the sdk needs from a node: two kinds of mailbox connection (ADR 0021
//! section 2.13), a directory connection that carries `/pigeon/directory/0`
//! requests, and a way to open each.
//!
//! The mailbox protocol `/pigeon/mailbox/1` is split by **connection class**,
//! and the split is in the types, so code that holds a class N connection
//! cannot send a class U request on it:
//!
//! - [`OwnMailboxNode`] is class U (own, unnamed): `Register` and `Get` of the
//!   device's own mailboxes, which prove possession of a key only this device
//!   holds and name no account;
//! - [`OutboundNode`] is class N (named or outbound): `Put` into the mailbox of
//!   a contact, whose clear envelope header names the sender (v1).
//!
//! The device authentication key is not in these traits: it is no mailbox key
//! any more (ADR 0021 section 2.1). Reading and registering take the mailbox
//! key `MK`; writing takes the write key `WK`.
//!
//! The traits return `impl Future + Send` so the futures can run on a
//! multi-threaded runtime. [`crate::libp2p_node`] is the real adapter; tests
//! use an in-memory one.

use std::future::Future;

use pigeon_crypto::{
    mailbox_key::MailboxKey, mailbox_registration::MailboxRegistration,
    mailbox_write_key::MailboxWriteKey,
};
use pigeon_net::directory::{DirectoryRequest, DirectoryResponse};
use pigeon_proto::mailbox::MailboxId;

use crate::error::TransportError;

/// A connection of class U (ADR 0021 section 2.13): requests that prove
/// possession of a key only this device holds and that name no account. It
/// serves the device's own mailboxes, and no other request.
pub trait OwnMailboxNode: Send {
    /// Registers a mailbox with its signed registration record (ADR 0021
    /// section 2.3). The node answers `DENIED` for every refusal of the record
    /// itself (a version at or below its floor, a removed registration, the
    /// held version with other bytes), so a caller cannot tell them apart.
    fn register(
        &mut self,
        record: &MailboxRegistration,
    ) -> impl Future<Output = Result<(), TransportError>> + Send;

    /// Reads the blobs of the mailbox of `mailbox_key`, oldest first, proving
    /// the right to read with a challenge signed by that key (ADR 0021 section
    /// 2.4). Reading does not remove them.
    fn fetch(
        &mut self,
        mailbox_key: &MailboxKey,
    ) -> impl Future<Output = Result<Vec<Vec<u8>>, TransportError>> + Send;
}

/// A connection of class N (ADR 0021 section 2.13): requests that name an
/// account or reach another party's mailbox.
pub trait OutboundNode: Send {
    /// Stores one padded blob in `mailbox`, with the write proof of `write_key`
    /// at `timestamp_ms` on the sender's clock (ADR 0021 section 2.5).
    fn put(
        &mut self,
        mailbox: &MailboxId,
        blob: Vec<u8>,
        write_key: &MailboxWriteKey,
        timestamp_ms: u64,
    ) -> impl Future<Output = Result<(), TransportError>> + Send;
}

/// Opens connections to nodes by address, one class at a time. Every call opens
/// a connection of its own with a fresh peer id (ADR 0018 option A): a class U
/// connection and a class N connection never share one.
pub trait NodeConnector: Send + Sync {
    /// The class U connection type this connector opens.
    type Own: OwnMailboxNode;
    /// The class N connection type this connector opens.
    type Outbound: OutboundNode;

    /// Connects to the node at `address` for the device's own mailboxes (the
    /// form of the address is the connector's own; for the libp2p adapter it is
    /// a multiaddr ending in `/p2p/<peer-id>`).
    fn connect_own(
        &self,
        address: &str,
    ) -> impl Future<Output = Result<Self::Own, TransportError>> + Send;

    /// Connects to the node at `address` to write into another party's mailbox.
    fn connect_outbound(
        &self,
        address: &str,
    ) -> impl Future<Output = Result<Self::Outbound, TransportError>> + Send;
}

/// One authenticated connection to a node's directory (`/pigeon/directory/0`,
/// ADR 0014): it carries one typed request and returns one typed response.
pub trait DirectoryNode: Send {
    /// The bytes of the node's peer id, as the handshake of this connection
    /// proved it. A prekey batch is signed for this node and no other.
    fn node_peer_id(&self) -> Vec<u8>;

    /// Sends one request and waits for its response.
    fn request(
        &mut self,
        request: DirectoryRequest,
    ) -> impl Future<Output = Result<DirectoryResponse, TransportError>> + Send;
}

/// Opens connections to the directory of nodes by address.
pub trait DirectoryConnector: Send + Sync {
    /// The connection type this connector opens.
    type Node: DirectoryNode;

    /// Connects to the directory of the node at `address` (for the libp2p
    /// adapter a multiaddr ending in `/p2p/<peer-id>`).
    fn connect_directory(
        &self,
        address: &str,
    ) -> impl Future<Output = Result<Self::Node, TransportError>> + Send;
}
