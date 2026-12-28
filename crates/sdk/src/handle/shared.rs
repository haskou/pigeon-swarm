// SPDX-License-Identifier: AGPL-3.0-only
//! One connector for the two users of the owner thread: the messenger, which takes it by value
//! and has no accessor to it, and the linking commands, which dial the node of a code and the
//! directory of step four with it (ADR 0028 section 2.9).
//!
//! Every dial of the owner thread and every request on the connections it opens go through here,
//! and here they end when the handle closes: a node is not waited for any more and none is asked
//! (module `ending`). So a command that is not cut runs to its end as it does with a node that is
//! gone.
//!
//! Every clone is on the owner thread, so the connector is created, used and dropped there like
//! before; the `Arc` only lets the session hold what the messenger holds.

mod ending;

use std::sync::Arc;

use pigeon_crypto::clock::MaybeSend;

use self::ending::{EndingNode, dial, request};
use crate::{
    closing::Closing,
    error::TransportError,
    identifiers::NetworkId,
    port::{
        AccessList, AccessSigner, DirectoryConnector, LinkingConnector, NetworkEntry, NodeConnector,
    },
};

/// The connector of the owner thread, shared by the messenger and the session.
pub(super) struct SharedConnector<C> {
    connector: Arc<C>,
    closing: Closing,
}

impl<C> SharedConnector<C> {
    /// Takes `connector`, whose dials and requests end when `closing` fires.
    pub(super) fn new(connector: C, closing: Closing) -> Self {
        Self {
            connector: Arc::new(connector),
            closing,
        }
    }
}

impl<C> Clone for SharedConnector<C> {
    fn clone(&self) -> Self {
        Self {
            connector: Arc::clone(&self.connector),
            closing: self.closing.clone(),
        }
    }
}

impl<C: NodeConnector> NodeConnector for SharedConnector<C> {
    type Own = EndingNode<C::Own>;
    type Outbound = EndingNode<C::Outbound>;

    fn connect_own(
        &self,
        network: &NetworkId,
        address: &str,
    ) -> impl Future<Output = Result<Self::Own, TransportError>> + MaybeSend {
        dial(&self.closing, async {
            self.connector.connect_own(network, address).await
        })
    }

    fn connect_outbound(
        &self,
        entry: NetworkEntry<'_>,
        address: &str,
    ) -> impl Future<Output = Result<Self::Outbound, TransportError>> + MaybeSend {
        dial(&self.closing, async move {
            self.connector.connect_outbound(entry, address).await
        })
    }
}

impl<C: DirectoryConnector> DirectoryConnector for SharedConnector<C> {
    type Node = EndingNode<C::Node>;

    fn connect_directory(
        &self,
        entry: NetworkEntry<'_>,
        address: &str,
    ) -> impl Future<Output = Result<Self::Node, TransportError>> + MaybeSend {
        dial(&self.closing, async move {
            self.connector.connect_directory(entry, address).await
        })
    }

    fn networks_of_account(
        &self,
        signer: AccessSigner<'_>,
        address: &str,
    ) -> impl Future<Output = Result<AccessList, TransportError>> + MaybeSend {
        request(&self.closing, async move {
            self.connector.networks_of_account(signer, address).await
        })
    }
}

impl<C: LinkingConnector> LinkingConnector for SharedConnector<C> {
    type Node = EndingNode<C::Node>;

    fn connect_linking(
        &self,
        network: &NetworkId,
        address: &str,
    ) -> impl Future<Output = Result<Self::Node, TransportError>> + MaybeSend {
        dial(&self.closing, async {
            self.connector.connect_linking(network, address).await
        })
    }
}
