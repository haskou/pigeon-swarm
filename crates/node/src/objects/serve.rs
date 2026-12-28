// SPDX-License-Identifier: AGPL-3.0-only
//! What the node serves of its objects on a stream of the block protocol (ADR 0009 sections 2.9
//! and 2.10): the limits come first, then the lookup, then the budget of each block and its
//! reads.

use std::{
    fs::File,
    future::{Future, ready},
    io,
    os::unix::fs::FileExt as _,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, PoisonError},
};

use pigeon_net::blocks::{BlockProvider, COPY_BYTES, Refusal, ServedObject};
use pigeon_platform::key_files::NodeInstanceName;
use pigeon_proto::{
    block_protocol::BlockRequest,
    object_manifest::{ObjectManifest, ObjectRoot},
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use super::{
    ObjectStore, ObjectStoreError, PullLinks, ServeLimits, StoreCap,
    budget::{AdmittedAnswer, Budgets, ListedPeers, Requester},
    driver::{self, Links},
    files,
};
use crate::{
    daily_bytes::Payer, node::SUMMARY_INTERVAL, node_proof::ConnectionClass,
    nonce_source::NonceSource,
};

/// One of the two files of an object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ObjectPart {
    /// The ciphertext.
    Blocks,
    /// One slot for the proof of each block.
    Proofs,
}

/// The objects that one network of the node holds. Each call works on the disk, on a thread that
/// may wait, and leaves no file open.
pub(crate) trait HeldObjects: Send + Sync + 'static {
    /// The manifest of the object `root` when the network holds it whole: its row says so, and
    /// both files are regular files of exactly the length that follows from the manifest.
    fn manifest(&self, root: &ObjectRoot) -> Result<Option<ObjectManifest>, ObjectStoreError>;

    /// Reads from byte `at` of one file of the object `root` into `buffer` and says how many
    /// bytes it read. It opens the file, checks it as [`Self::manifest`] does and closes it.
    fn read(
        &self,
        root: &ObjectRoot,
        manifest: &ObjectManifest,
        part: ObjectPart,
        at: u64,
        buffer: &mut [u8],
    ) -> io::Result<usize>;
}

/// The objects of `network` in the store of the node.
struct StoredObjects {
    store: Arc<Mutex<ObjectStore>>,
    data_dir: PathBuf,
    network: NodeInstanceName,
}

impl StoredObjects {
    /// What the row of the held object `root` has for a manifest.
    fn manifest_in_row(&self, root: &ObjectRoot) -> Result<Option<Vec<u8>>, ObjectStoreError> {
        let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
        store.rows.manifest(&self.network, root)
    }

    /// Opens one file of the object `root`: a regular file, not behind a link, of exactly the
    /// length that follows from the manifest.
    fn open(
        &self,
        root: &ObjectRoot,
        manifest: &ObjectManifest,
        part: ObjectPart,
    ) -> io::Result<File> {
        let [blocks, proofs] = files::of_object(&self.data_dir, &self.network, root);
        let (path, whole) = match part {
            ObjectPart::Blocks => (blocks, manifest.object_len()),
            ObjectPart::Proofs => (proofs, proof_at(manifest, manifest.block_count())),
        };
        match files::open_regular(&path)? {
            Some((file, len)) if len == whole => Ok(file),
            Some(_) | None => Err(io::ErrorKind::InvalidData.into()),
        }
    }
}

/// Where the slot of block `index` begins in the proofs of an object. It fits: an object has at
/// most 2^48 blocks, and a slot is shorter than one of them.
pub(super) fn proof_at(manifest: &ObjectManifest, index: u64) -> u64 {
    index * files::slot_len(manifest.block_count()) as u64
}

impl HeldObjects for StoredObjects {
    fn manifest(&self, root: &ObjectRoot) -> Result<Option<ObjectManifest>, ObjectStoreError> {
        let manifest = self
            .manifest_in_row(root)?
            .and_then(|bytes| ObjectManifest::decode(&bytes).ok());
        let is_whole = |manifest: &ObjectManifest| {
            [ObjectPart::Blocks, ObjectPart::Proofs]
                .into_iter()
                .all(|part| self.open(root, manifest, part).is_ok())
        };
        Ok(manifest.filter(is_whole))
    }

    fn read(
        &self,
        root: &ObjectRoot,
        manifest: &ObjectManifest,
        part: ObjectPart,
        at: u64,
        buffer: &mut [u8],
    ) -> io::Result<usize> {
        self.open(root, manifest, part)?.read_at(buffer, at)
    }
}

/// The places of the reads of the disk, which all networks of the node share.
#[derive(Clone)]
pub(crate) struct ReadPlaces(Arc<Semaphore>);

impl ReadPlaces {
    /// Places for `reads_at_once` reads.
    pub(crate) fn new(reads_at_once: usize) -> Self {
        Self(Arc::new(Semaphore::new(reads_at_once)))
    }

    /// Runs `work` in a place, on a thread that may wait for the disk. The place comes with what
    /// was read: it is free when the caller drops it, or when `work` ends for a caller that is
    /// gone.
    async fn run<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> io::Result<T> + Send + 'static,
    ) -> io::Result<(T, OwnedSemaphorePermit)> {
        let place = Arc::clone(&self.0).acquire_owned().await;
        let place = place.map_err(io::Error::other)?;
        tokio::task::spawn_blocking(move || Ok((work()?, place))).await?
    }
}

/// The objects of the node, what it serves of them and what it pulls, over all its networks.
pub struct ObjectServing {
    store: Arc<Mutex<ObjectStore>>,
    data_dir: PathBuf,
    limits: ServeLimits,
    reads: ReadPlaces,
    links: Links,
}

impl ObjectServing {
    /// The objects in the data directory `data_dir`, served inside `limits`.
    ///
    /// # Errors
    /// As [`ObjectStore::open`].
    pub fn open(data_dir: &Path, limits: ServeLimits) -> Result<Self, ObjectStoreError> {
        Ok(Self {
            store: Arc::new(Mutex::new(ObjectStore::open(data_dir)?)),
            data_dir: data_dir.to_owned(),
            limits,
            reads: ReadPlaces::new(limits.settings().reads_at_once),
            links: Links::default(),
        })
    }

    /// The pulls of `network` use the connections of `links` from now on.
    pub(crate) fn pull_through(&self, network: NodeInstanceName, links: &PullLinks) {
        self.links.add(network, links.sender());
    }

    /// Makes the pulls that the owner orders, under his `cap`, forever: spawn it once every
    /// network is there, and abort the task at shutdown. The random order in which a pull asks
    /// other nodes for a path comes from `nonces`.
    pub fn pulls(
        &self,
        cap: StoreCap,
        nonces: Arc<dyn NonceSource>,
    ) -> impl Future<Output = ()> + Send + 'static {
        driver::run(Arc::clone(&self.store), cap, self.links.clone(), nonces)
    }

    /// What serves the objects of `network`, with the budgets of that network.
    pub(crate) fn server(&self, network: NodeInstanceName, listed: ListedPeers) -> ObjectServer {
        let objects = StoredObjects {
            store: Arc::clone(&self.store),
            data_dir: self.data_dir.clone(),
            network,
        };
        ObjectServer::new(Arc::new(objects), self.limits, listed, self.reads.clone())
    }
}

/// Serves the objects of one network inside its limits. Its budgets are full when it is made,
/// and its copies share them.
#[derive(Clone)]
pub(crate) struct ObjectServer(Arc<Serving>);

struct Serving {
    objects: Arc<dyn HeldObjects>,
    listed: ListedPeers,
    budgets: Arc<Budgets>,
    reads: ReadPlaces,
}

impl ObjectServer {
    /// A server of `objects` for a network whose owner lists `listed`.
    pub(crate) fn new(
        objects: Arc<dyn HeldObjects>,
        limits: ServeLimits,
        listed: ListedPeers,
        reads: ReadPlaces,
    ) -> Self {
        Self(Arc::new(Serving {
            objects,
            budgets: Arc::new(Budgets::new(&limits, &listed)),
            listed,
            reads,
        }))
    }

    /// What answers one stream of `requester`, on a connection of `class`. A private network
    /// has no classes.
    pub(crate) fn provider(
        &self,
        requester: Requester,
        class: Option<ConnectionClass>,
    ) -> ObjectProvider {
        ObjectProvider {
            payer: self.0.listed.payer(requester, class),
            serving: Arc::clone(&self.0),
        }
    }

    /// Writes one line with the count of the requests and the blocks that a limit refused since
    /// the last call, when there were some.
    pub(crate) fn flush_summary(&self) {
        let over_limit = self.0.budgets.take_over_limit();
        if over_limit > 0 {
            tracing::info!(
                protocol = "blocks/1",
                interval_secs = SUMMARY_INTERVAL.as_secs(),
                over_limit,
                "requests and blocks of stored objects refused over a limit in the last interval"
            );
        }
    }
}

/// What answers the requests of one stream.
pub(crate) struct ObjectProvider {
    serving: Arc<Serving>,
    payer: Payer,
}

impl BlockProvider for ObjectProvider {
    type Object = ObjectAnswer;

    async fn admit(&self, request: &BlockRequest) -> Result<ObjectAnswer, Refusal> {
        let budgets = &self.serving.budgets;
        let admitted = budgets.admit(self.payer).ok_or(Refusal::Busy)?;
        let root = *request.object();
        let objects = Arc::clone(&self.serving.objects);
        let lookup = move || objects.manifest(&root).map_err(io::Error::other);
        let manifest = match self.serving.reads.run(lookup).await {
            Ok((found, _)) => found.ok_or(Refusal::Unavailable)?,
            Err(error) => {
                tracing::debug!(%error, "the lookup of an object failed");
                return Err(Refusal::Unavailable);
            }
        };
        Ok(ObjectAnswer {
            serving: Arc::clone(&self.serving),
            root,
            manifest,
            admitted,
        })
    }
}

/// One object for the time of one answer.
pub(crate) struct ObjectAnswer {
    serving: Arc<Serving>,
    root: ObjectRoot,
    manifest: ObjectManifest,
    admitted: AdmittedAnswer,
}

impl ObjectAnswer {
    /// Reads at most `len` bytes. They come with their place, so no more of them wait in memory
    /// than there are places.
    async fn read_part(
        &self,
        part: ObjectPart,
        at: u64,
        len: usize,
    ) -> io::Result<(Vec<u8>, OwnedSemaphorePermit)> {
        let objects = Arc::clone(&self.serving.objects);
        let (root, manifest) = (self.root, self.manifest);
        let read = move || {
            let mut bytes = vec![0; len];
            let count = objects.read(&root, &manifest, part, at, &mut bytes)?;
            bytes.truncate(count);
            Ok(bytes)
        };
        self.serving.reads.run(read).await
    }
}

impl ServedObject for ObjectAnswer {
    fn manifest(&self) -> &ObjectManifest {
        &self.manifest
    }

    fn stored_len(&mut self, index: u64) -> impl Future<Output = Result<u64, Refusal>> + Send {
        let len = self.manifest.block_len(index);
        ready(if self.admitted.take_block(len) {
            Ok(len)
        } else {
            Err(Refusal::Busy)
        })
    }

    async fn proof(&mut self, index: u64) -> Result<Vec<u8>, Refusal> {
        let at = proof_at(&self.manifest, index);
        let len = self.manifest.proof_len(index);
        match self.read_part(ObjectPart::Proofs, at, len).await {
            Ok((proof, _)) => Ok(proof),
            Err(_) => Err(Refusal::Unavailable),
        }
    }

    async fn read(&mut self, index: u64, offset: u64, buffer: &mut [u8]) -> io::Result<usize> {
        let at = index * self.manifest.block_size().bytes() + offset;
        let len = buffer.len().min(COPY_BYTES);
        let (bytes, _place) = self.read_part(ObjectPart::Blocks, at, len).await?;
        buffer[..bytes.len()].copy_from_slice(&bytes);
        Ok(bytes.len())
    }
}

#[cfg(test)]
mod tests;
