// SPDX-License-Identifier: AGPL-3.0-only
//! The real connector with one gate: the confirm of the own mailbox waits while the test holds it,
//! as a node that does not answer would make it wait. It makes the window between the open of a
//! blob and the end of the read a window the test can cut (the owner thread confirms the blobs of
//! the last read before it returns the next one).

use std::{
    future::Future,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use pigeon_crypto::{
    clock::{MaybeSend, Timer as _},
    mailbox_key::MailboxKey,
    mailbox_registration::MailboxRegistration,
};
use pigeon_libp2p_client::Libp2pConnector;
use pigeon_platform::timer::TokioTimer;
use pigeon_proto::mailbox_v1::MailboxBlobDigests;
use pigeon_sdk::{
    error::TransportError,
    port::{DirectoryConnector, LinkingConnector, NodeConnector, OwnMailboxNode, SendPermit},
};

/// What the test and the connector share: whether the confirm is held, whether one waits, and the
/// digests the node confirmed.
#[derive(Default)]
pub struct Hold {
    held: AtomicBool,
    waiting: AtomicBool,
    confirmed: Mutex<Vec<[u8; 32]>>,
}

impl Hold {
    /// The confirms of the own mailbox wait while `held` is set.
    pub fn hold(&self, held: bool) {
        self.held.store(held, Ordering::SeqCst);
    }

    /// Whether a confirm waits now.
    pub fn is_waiting(&self) -> bool {
        self.waiting.load(Ordering::SeqCst)
    }

    /// The digests the node confirmed, in order, one entry per blob.
    pub fn confirmed(&self) -> Vec<[u8; 32]> {
        self.confirmed.lock().unwrap().clone()
    }
}

/// [`Libp2pConnector`] whose own mailbox confirms stop at a [`Hold`].
pub struct Gated {
    pub hold: Arc<Hold>,
    /// The connector of the party of the test, which types the nodes the test started.
    pub connector: Libp2pConnector,
}

/// The class U connection of [`Gated`].
pub struct GatedOwn {
    inner: <Libp2pConnector as NodeConnector>::Own,
    hold: Arc<Hold>,
}

impl NodeConnector for Gated {
    type Own = GatedOwn;
    type Outbound = <Libp2pConnector as NodeConnector>::Outbound;

    fn connect_own(
        &self,
        network: &pigeon_sdk::NetworkId,
        address: &str,
    ) -> impl Future<Output = Result<GatedOwn, TransportError>> + MaybeSend {
        let (connecting, hold) = (
            self.connector.connect_own(network, address),
            Arc::clone(&self.hold),
        );
        async move {
            Ok(GatedOwn {
                inner: connecting.await?,
                hold,
            })
        }
    }

    fn connect_outbound(
        &self,
        entry: pigeon_sdk::port::NetworkEntry<'_>,
        address: &str,
    ) -> impl Future<Output = Result<Self::Outbound, TransportError>> + MaybeSend {
        self.connector.connect_outbound(entry, address)
    }
}

impl DirectoryConnector for Gated {
    type Node = <Libp2pConnector as DirectoryConnector>::Node;

    fn connect_directory(
        &self,
        entry: pigeon_sdk::port::NetworkEntry<'_>,
        address: &str,
    ) -> impl Future<Output = Result<Self::Node, TransportError>> + MaybeSend {
        self.connector.connect_directory(entry, address)
    }
}

impl LinkingConnector for Gated {
    type Node = <Libp2pConnector as LinkingConnector>::Node;

    fn connect_linking(
        &self,
        network: &pigeon_sdk::NetworkId,
        address: &str,
    ) -> impl Future<Output = Result<Self::Node, TransportError>> + MaybeSend {
        self.connector.connect_linking(network, address)
    }
}

impl OwnMailboxNode for GatedOwn {
    fn register(
        &mut self,
        record: &MailboxRegistration,
        permit: SendPermit<'_>,
    ) -> impl Future<Output = Result<(), TransportError>> + MaybeSend {
        self.inner.register(record, permit)
    }

    fn node_peer_id(&self) -> Option<Vec<u8>> {
        OwnMailboxNode::node_peer_id(&self.inner)
    }

    fn fetch(
        &mut self,
        mailbox_key: &MailboxKey,
    ) -> impl Future<Output = Result<Vec<Vec<u8>>, TransportError>> + MaybeSend {
        self.inner.fetch(mailbox_key)
    }

    async fn confirm(
        &mut self,
        mailbox_key: &MailboxKey,
        confirm_ts_ms: u64,
        digests: &MailboxBlobDigests,
    ) -> Result<(), TransportError> {
        while self.hold.held.load(Ordering::SeqCst) {
            self.hold.waiting.store(true, Ordering::SeqCst);
            TokioTimer.sleep(Duration::from_millis(5)).await;
        }
        self.hold.waiting.store(false, Ordering::SeqCst);
        self.inner
            .confirm(mailbox_key, confirm_ts_ms, digests)
            .await?;
        self.hold
            .confirmed
            .lock()
            .unwrap()
            .extend(digests.as_slice().iter().map(|digest| *digest.as_bytes()));
        Ok(())
    }
}
