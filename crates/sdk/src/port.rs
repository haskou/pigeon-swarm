// SPDX-License-Identifier: AGPL-3.0-only
//! What the messenger needs from a node: a connection that can register a
//! mailbox, store a blob in it and read it back, and a way to open one.
//!
//! The traits return `impl Future + Send` so the futures can run on a
//! multi-threaded runtime. [`crate::libp2p_node`] is the real adapter; tests
//! use an in-memory one.

use std::future::Future;

use pigeon_crypto::device_auth::DeviceAuthKey;
use pigeon_proto::mailbox::MailboxId;

use crate::error::TransportError;

/// One authenticated connection to a node.
pub trait MailboxNode: Send {
    /// Registers `mailbox` with the public half of `key`, proving possession
    /// of the private half.
    fn register(
        &mut self,
        mailbox: &MailboxId,
        key: &DeviceAuthKey,
    ) -> impl Future<Output = Result<(), TransportError>> + Send;

    /// Stores one padded blob in `mailbox`.
    fn put(
        &mut self,
        mailbox: &MailboxId,
        blob: Vec<u8>,
    ) -> impl Future<Output = Result<(), TransportError>> + Send;

    /// Reads the blobs of `mailbox`, oldest first, proving the right to read
    /// with `key`. Reading does not remove them.
    fn fetch(
        &mut self,
        mailbox: &MailboxId,
        key: &DeviceAuthKey,
    ) -> impl Future<Output = Result<Vec<Vec<u8>>, TransportError>> + Send;
}

/// Opens connections to nodes by address.
pub trait NodeConnector: Send + Sync {
    /// The connection type this connector opens.
    type Node: MailboxNode;

    /// Connects to the node at `address` (the form is the connector's own; for
    /// the libp2p adapter it is a multiaddr ending in `/p2p/<peer-id>`).
    fn connect(
        &self,
        address: &str,
    ) -> impl Future<Output = Result<Self::Node, TransportError>> + Send;
}
