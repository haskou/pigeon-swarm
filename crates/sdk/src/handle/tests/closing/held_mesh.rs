// SPDX-License-Identifier: AGPL-3.0-only
//! The in-memory network of `test_support::mesh`, which takes copies, with a gate a test closes in
//! front of the directory dials, of the fetch of one device list or bundle or of the intro sends:
//! the request that is held is one that a node would have answered.

use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};

use pigeon_crypto::{identity_records::device_list::RemoteDevice, mailbox_write_proof::PutSigner};
use pigeon_platform::clock::SystemClock;
use pigeon_proto::{
    directory::{DirectoryRequest, DirectoryResponse, RecordKind},
    mailbox_id::MailboxId,
    mailbox_v1::IntroBlobNames,
};

use super::super::{
    fixture::{Home, runtime},
    net::Gate,
};
use crate::{
    error::{IntroSendError, TransportError},
    handle::{Handle, HandleLimits},
    port::{
        DirectoryConnector, DirectoryNode, IntroNode, IntroSigner, LinkingConnector, NodeConnector,
        OutboundNode, OwnIntroQueue, PutPermit, SendPermit, ViaClient,
    },
    test_support::mesh::{Mesh, MeshDirectory, MeshOutbound, MeshOwn},
};

/// What waits at the gate of a [`HeldMesh`].
#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::handle::tests) enum Held {
    Nothing,
    DirectoryDials,
    /// The directory dials to this address only.
    DirectoryDialsTo(&'static str),
    /// The fetches of the device list of this account.
    ListOf([u8; 32]),
    /// The fetch of the bundle of the device with this number.
    BundleOf(u8),
    IntroSends,
}

/// The gate, shared by the test and the connections. It starts open to everything: nothing is held
/// before [`Holds::hold`].
pub(in crate::handle::tests) struct Holds {
    what: Held,
    on: AtomicBool,
    pub(in crate::handle::tests) gate: Gate,
    waiting: AtomicUsize,
}

impl Holds {
    pub(in crate::handle::tests) fn of(what: Held) -> Arc<Self> {
        Arc::new(Self {
            what,
            on: AtomicBool::new(false),
            gate: Gate::closed(),
            waiting: AtomicUsize::new(0),
        })
    }

    /// Holds what this value names from now on.
    pub(in crate::handle::tests) fn hold(&self) {
        self.on.store(true, Ordering::SeqCst);
    }

    /// How many requests came to the gate.
    pub(in crate::handle::tests) fn waiting(&self) -> usize {
        self.waiting.load(Ordering::SeqCst)
    }

    async fn pass(&self, what: Held) {
        if self.what == what && self.on.load(Ordering::SeqCst) {
            self.waiting.fetch_add(1, Ordering::SeqCst);
            self.gate.pass().await;
        }
    }
}

struct HeldMesh {
    mesh: Mesh,
    holds: Arc<Holds>,
}

/// A handle of the profile of `home` whose nodes are the ones of `mesh`, with the gate of `holds`.
pub(in crate::handle::tests) async fn handle_over(
    home: &Home,
    mesh: &Mesh,
    holds: &Arc<Holds>,
) -> Handle {
    let net = HeldMesh {
        mesh: mesh.clone(),
        holds: Arc::clone(holds),
    };
    let clock = Arc::new(SystemClock);
    Handle::spawn_on(
        runtime(),
        HandleLimits::default(),
        clock,
        net,
        home.opener(),
    )
    .await
    .unwrap()
}

/// A class N connection whose intro sends may wait at the gate.
pub(in crate::handle::tests) struct HeldOutbound {
    inner: MeshOutbound,
    holds: Arc<Holds>,
}

impl OutboundNode for HeldOutbound {
    fn put(
        &mut self,
        mailbox: &MailboxId,
        blob: Vec<u8>,
        write_key: &dyn PutSigner,
        timestamp_ms: u64,
        permit: PutPermit<'_>,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        self.inner
            .put(mailbox, blob, write_key, timestamp_ms, permit)
    }
}

impl IntroNode for HeldOutbound {
    async fn send_intro(
        &mut self,
        device: &RemoteDevice,
        blob: Vec<u8>,
        permit: SendPermit<'_>,
    ) -> Result<(), IntroSendError> {
        self.holds.pass(Held::IntroSends).await;
        self.inner.send_intro(device, blob, permit).await
    }

    fn read_own_intro(
        &mut self,
        own: &OwnIntroQueue,
        signer: IntroSigner<'_>,
    ) -> impl Future<Output = Result<Vec<Vec<u8>>, TransportError>> + Send {
        self.inner.read_own_intro(own, signer)
    }

    fn confirm_own_intro(
        &mut self,
        own: &OwnIntroQueue,
        names: &IntroBlobNames,
        signer: IntroSigner<'_>,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        self.inner.confirm_own_intro(own, names, signer)
    }
}

impl NodeConnector for HeldMesh {
    type Own = MeshOwn;
    type Outbound = HeldOutbound;

    fn connect_own(
        &self,
        network: &crate::NetworkId,
        address: &str,
    ) -> impl Future<Output = Result<MeshOwn, TransportError>> + Send {
        self.mesh.connect_own(network, address)
    }

    async fn connect_outbound(
        &self,
        entry: crate::port::NetworkEntry<'_>,
        address: &str,
    ) -> Result<HeldOutbound, TransportError> {
        Ok(HeldOutbound {
            inner: self.mesh.connect_outbound(entry, address).await?,
            holds: Arc::clone(&self.holds),
        })
    }
}

/// A directory connection whose fetch of one device list or bundle may wait at the gate.
pub(in crate::handle::tests) struct HeldDirectory {
    inner: MeshDirectory,
    holds: Arc<Holds>,
}

impl DirectoryNode for HeldDirectory {
    fn node_peer_id(&self) -> Vec<u8> {
        self.inner.node_peer_id()
    }

    async fn request(
        &mut self,
        request: DirectoryRequest,
        via: &ViaClient,
    ) -> Result<DirectoryResponse, TransportError> {
        match &request {
            DirectoryRequest::FetchRecord {
                kind: RecordKind::DeviceList,
                account_id,
            } => self.holds.pass(Held::ListOf(*account_id)).await,
            DirectoryRequest::FetchBundle { device_id, .. } => {
                self.holds.pass(Held::BundleOf(*device_id)).await;
            }
            _ => {}
        }
        self.inner.request(request, via).await
    }
}

impl DirectoryConnector for HeldMesh {
    type Node = HeldDirectory;

    async fn connect_directory(
        &self,
        entry: crate::port::NetworkEntry<'_>,
        address: &str,
    ) -> Result<HeldDirectory, TransportError> {
        let dial = match self.holds.what {
            to @ Held::DirectoryDialsTo(held) if held == address => to,
            _ => Held::DirectoryDials,
        };
        self.holds.pass(dial).await;
        Ok(HeldDirectory {
            inner: self.mesh.connect_directory(entry, address).await?,
            holds: Arc::clone(&self.holds),
        })
    }
}

impl LinkingConnector for HeldMesh {
    type Node = MeshOutbound;

    fn connect_linking(
        &self,
        network: &crate::NetworkId,
        address: &str,
    ) -> impl Future<Output = Result<MeshOutbound, TransportError>> + Send {
        self.mesh.connect_linking(network, address)
    }
}
