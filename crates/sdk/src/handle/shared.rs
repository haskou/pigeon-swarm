// SPDX-License-Identifier: AGPL-3.0-only
//! One connector for the two users of the owner thread: the messenger, which takes it by value
//! and has no accessor to it, and the linking commands, which dial the node of a code and the
//! directory of step four with it (ADR 0028 section 2.9).
//!
//! Every clone is on the owner thread, so the connector is created, used and dropped there like
//! before; the `Arc` only lets the session hold what the messenger holds.

use std::sync::Arc;

use pigeon_crypto::clock::MaybeSend;

use crate::{
    error::TransportError,
    port::{DirectoryConnector, LinkingConnector, NodeConnector},
};

/// The connector of the owner thread, shared by the messenger and the session.
pub(super) struct SharedConnector<C>(Arc<C>);

impl<C> SharedConnector<C> {
    /// Takes `connector`.
    pub(super) fn new(connector: C) -> Self {
        Self(Arc::new(connector))
    }
}

impl<C> Clone for SharedConnector<C> {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

impl<C: NodeConnector> NodeConnector for SharedConnector<C> {
    type Own = C::Own;
    type Outbound = C::Outbound;

    fn connect_own(
        &self,
        address: &str,
    ) -> impl Future<Output = Result<Self::Own, TransportError>> + MaybeSend {
        self.0.connect_own(address)
    }

    fn connect_outbound(
        &self,
        address: &str,
    ) -> impl Future<Output = Result<Self::Outbound, TransportError>> + MaybeSend {
        self.0.connect_outbound(address)
    }
}

impl<C: DirectoryConnector> DirectoryConnector for SharedConnector<C> {
    type Node = C::Node;

    fn connect_directory(
        &self,
        address: &str,
    ) -> impl Future<Output = Result<Self::Node, TransportError>> + MaybeSend {
        self.0.connect_directory(address)
    }
}

impl<C: LinkingConnector> LinkingConnector for SharedConnector<C> {
    type Node = C::Node;

    fn connect_linking(
        &self,
        address: &str,
    ) -> impl Future<Output = Result<Self::Node, TransportError>> + MaybeSend {
        self.0.connect_linking(address)
    }
}
