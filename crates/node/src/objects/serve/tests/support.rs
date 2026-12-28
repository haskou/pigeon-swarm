// SPDX-License-Identifier: AGPL-3.0-only
//! Objects that are only a manifest and count what is asked of them, and who asks for them.

use std::{
    collections::HashMap,
    io,
    net::{IpAddr, Ipv4Addr},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use libp2p::PeerId;
use pigeon_proto::{
    block_protocol::{BlockRange, BlockRequest},
    object_manifest::{BlockSize, ObjectManifest, ObjectRoot, TreeRoot},
};

use super::super::*;
use crate::{
    connection_gate::{PrefixLengths, SourceKeys},
    mailbox_v1::replica::ReplicaPeers,
    objects::ServeSettings,
};

/// The blocks of 64 KiB in a day of the network.
pub(super) const DAY: u64 = 16_384;
/// The blocks of 64 KiB in one share of it.
pub(super) const SHARE: u64 = 2_048;
/// The most blocks of one request.
const RANGE: u64 = 64;
/// The bytes of one block.
pub(super) const BLOCK: u64 = 65_536;

/// The class of a connection where a proof of work verified.
pub(super) const NODE: Option<ConnectionClass> = Some(ConnectionClass::Node);

/// An object of more blocks than any test asks for.
pub(super) const LARGE: u8 = 1;
/// A root that no network holds.
pub(super) const UNKNOWN: u8 = 0xff;

/// The root that the tests give to the object `name`. The server computes no hash.
pub(super) fn root(name: u8) -> ObjectRoot {
    ObjectRoot::new([name; 32])
}

/// Objects without a byte, with the count of the lookups and of the reads.
pub(super) struct Shelf {
    manifests: HashMap<ObjectRoot, ObjectManifest>,
    lookups: AtomicUsize,
    reads: AtomicUsize,
}

impl Shelf {
    /// The object [`LARGE`] and these ones, each with its name and its length.
    pub(super) fn with(objects: &[(u8, u64)]) -> Arc<Self> {
        let manifest = |len: u64| {
            let len = len.try_into().unwrap();
            ObjectManifest::new(BlockSize::MIN, len, TreeRoot::new([7; 32]))
        };
        let large = (LARGE, 2 * DAY * BLOCK);
        let manifests = objects
            .iter()
            .chain([&large])
            .map(|(name, len)| (root(*name), manifest(*len)));
        Arc::new(Self {
            manifests: manifests.collect(),
            lookups: AtomicUsize::new(0),
            reads: AtomicUsize::new(0),
        })
    }

    /// The lookups and the reads so far.
    pub(super) fn counts(&self) -> (usize, usize) {
        let count = |counter: &AtomicUsize| counter.load(Ordering::Acquire);
        (count(&self.lookups), count(&self.reads))
    }
}

impl HeldObjects for Shelf {
    fn manifest(&self, root: &ObjectRoot) -> Result<Option<ObjectManifest>, ObjectStoreError> {
        self.lookups.fetch_add(1, Ordering::AcqRel);
        Ok(self.manifests.get(root).copied())
    }

    fn read(
        &self,
        _root: &ObjectRoot,
        _manifest: &ObjectManifest,
        _part: ObjectPart,
        _at: u64,
        _buffer: &mut [u8],
    ) -> io::Result<usize> {
        self.reads.fetch_add(1, Ordering::AcqRel);
        Err(io::ErrorKind::Unsupported.into())
    }
}

/// The limits of these tests.
pub(super) fn limits() -> ServeLimits {
    ServeLimits::new(ServeSettings {
        gib_per_day: 1,
        ..ServeSettings::default()
    })
    .unwrap()
}

/// A server of the public network, whose owner lists `listed`.
pub(super) fn server(objects: Arc<dyn HeldObjects>, listed: &[PeerId]) -> ObjectServer {
    let listed = ReplicaPeers::from_configured(listed.iter().copied());
    ObjectServer::new(
        objects,
        limits(),
        ListedPeers::Public(listed),
        ReadPlaces::new(16),
    )
}

/// The source `203.0.113.<host>`. Each host is a source prefix of its own.
pub(super) fn source(host: u8) -> SourceKeys {
    PrefixLengths::new(32, 56)
        .unwrap()
        .keys_of_ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, host)))
}

/// `peer` on a connection from [`source`]`(host)`.
pub(super) fn direct(peer: PeerId, host: u8) -> Requester {
    let source = source(host);
    Requester::Direct { peer, source }
}

/// A peer that no test saw before, from [`source`]`(host)`.
pub(super) fn stranger(host: u8) -> Requester {
    direct(PeerId::random(), host)
}

/// Asks for the manifest of the object `name` and drops the answer.
pub(super) async fn ask(
    server: &ObjectServer,
    requester: Requester,
    class: Option<ConnectionClass>,
    name: u8,
) -> Result<(), Refusal> {
    let request = BlockRequest::Manifest(root(name));
    let answer = server.provider(requester, class).admit(&request).await;
    answer.map(drop)
}

/// Whether `server` has not one more block for `requester` now.
pub(super) async fn is_refused(server: &ObjectServer, requester: Requester) -> bool {
    ask(server, requester, NODE, LARGE).await == Err(Refusal::Busy)
}

/// Asks for `wanted` blocks of the object `name` from block `first`, one request after the
/// other, and says how many of them the server gave before it was busy.
pub(super) async fn take_from(
    server: &ObjectServer,
    (requester, class): (Requester, Option<ConnectionClass>),
    name: u8,
    (first, wanted): (u64, u64),
) -> u64 {
    let provider = server.provider(requester, class);
    let mut taken = 0;
    while taken < wanted {
        let count = u8::try_from(RANGE.min(wanted - taken)).unwrap();
        let range = BlockRange::new(first + taken, count).unwrap();
        let request = BlockRequest::Range(root(name), range);
        let mut answer = match provider.admit(&request).await {
            Ok(answer) => answer,
            Err(refusal) => {
                assert_eq!(refusal, Refusal::Busy);
                return taken;
            }
        };
        for index in range.first()..range.end() {
            match answer.stored_len(index).await {
                Ok(len) => assert_eq!(len, answer.manifest().block_len(index)),
                Err(refusal) => {
                    assert_eq!(refusal, Refusal::Busy);
                    return taken;
                }
            }
            taken += 1;
        }
    }
    taken
}

/// Asks for `wanted` blocks of [`LARGE`] on a connection of the node class.
pub(super) async fn take(server: &ObjectServer, requester: Requester, wanted: u64) -> u64 {
    take_from(server, (requester, NODE), LARGE, (0, wanted)).await
}
