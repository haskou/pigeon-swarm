// SPDX-License-Identifier: AGPL-3.0-only
//! One pull of an object from other nodes (ADR 0009 section 2.10), in this order: the manifest,
//! from the row or from a node; the cap, the row and the files in one transaction; the blocks
//! that the files have already; the missing blocks; the wait for the disk; the state held.
//!
//! The pull looks twice a second whether its row is there, and ends when the owner removed it.
//! Every change of the row names its turn, so a pull never ends the row of a later order.

use std::{
    future::Future,
    sync::{Arc, Mutex},
    time::Duration,
};

use pigeon_crypto::object_blocks::VerifiedManifest;
use pigeon_net::blocks::{BlockSource, DownloadError, DownloadLimits, download};
use pigeon_platform::error_chain::chain_text;
use pigeon_proto::block_protocol::ObjectUnavailable;
use tokio::time::sleep;

use super::{
    Checked, ObjectStore, ObjectStoreError, StoreCap,
    files::{self, PartialFiles},
    orders::{PullFailure, PullOrder, PullState},
    rows::{Claimed, Reserved},
    sink::{FileSink, NodeDisk, PullDisk},
};

mod kept;
mod nodes;

use nodes::Tries;

/// The time between two looks at the row of the pull that runs. A pull stops within one second
/// after its removal.
const LOOK_AGAIN: Duration = Duration::from_millis(500);

/// Makes the pulls of the node, one after the other.
pub(crate) struct Puller {
    store: Arc<Mutex<ObjectStore>>,
    cap: StoreCap,
    disk: Arc<dyn PullDisk>,
}

/// Why a pull ends without the object.
enum End {
    /// The files and their bytes stay for a new order.
    Failed(PullFailure),
    /// No node gave the manifest, the object does not fit, or its new files cannot be made:
    /// nothing is kept.
    FailedEmpty(PullFailure),
    /// The owner removed the order.
    Gone,
}

impl Puller {
    /// Pulls into `store`, under the cap of the owner.
    pub(crate) fn new(store: Arc<Mutex<ObjectStore>>, cap: StoreCap) -> Self {
        Self {
            store,
            cap,
            disk: Arc::new(NodeDisk),
        }
    }

    /// The same with `disk` for the writes.
    #[cfg(test)]
    pub(crate) fn writing_to(self, disk: Arc<dyn PullDisk>) -> Self {
        Self { disk, ..self }
    }

    /// [`Self::run_with`] with nodes that are there already.
    #[cfg(test)]
    pub(crate) async fn run<R: BlockSource>(
        &self,
        order: &PullOrder,
        sources: &[R],
    ) -> Result<Option<PullState>, ObjectStoreError> {
        self.run_with(order, || std::future::ready(sources)).await
    }

    /// Does what `order` says with the ways that `reach` gives, writes how it ended into its row
    /// and gives the same. `None` when the owner removed the object meanwhile: then no file of
    /// it is left. A caller that drops this leaves a pull that goes on when it is called again.
    ///
    /// `reach` is called only when a node is needed: for the manifest, and once more for the
    /// blocks. Between the two the pull reads its files, which may take longer than a connection
    /// stays open without a stream.
    ///
    /// # Errors
    /// [`ObjectStoreError`] when the row cannot be read. A change of it that fails is tried
    /// again at the next look.
    pub(crate) async fn run_with<R, N, F>(
        &self,
        order: &PullOrder,
        reach: impl FnMut() -> F + Send,
    ) -> Result<Option<PullState>, ObjectStoreError>
    where
        R: BlockSource,
        N: AsRef<[R]> + Sync,
        F: Future<Output = N> + Send,
    {
        let wanted = order.clone();
        let claimed = self
            .on_store(move |store| store.rows.claim(&wanted))
            .await?;
        let Some(claimed) = claimed else {
            return Ok(None);
        };
        let turn = claimed.turn;
        let pull = async {
            let ended = self.fetch(order, claimed, reach).await;
            self.end(order, turn, ended).await
        };
        Ok(tokio::select! {
            biased;
            ended = pull => ended,
            () = self.until_removed(turn) => None,
        })
    }

    /// Ends when the row of `turn` is gone. A look that fails says nothing.
    async fn until_removed(&self, turn: i64) {
        loop {
            sleep(LOOK_AGAIN).await;
            let look = self.on_store(move |store| store.rows.has_turn(turn));
            if matches!(look.await, Ok(false)) {
                return;
            }
        }
    }

    /// Fetches the object and gives its length once it is whole on the disk.
    async fn fetch<R, N, F>(
        &self,
        order: &PullOrder,
        claimed: Claimed,
        mut reach: impl FnMut() -> F + Send,
    ) -> Result<u64, End>
    where
        R: BlockSource,
        N: AsRef<[R]> + Sync,
        F: Future<Output = N> + Send,
    {
        let tries = Tries::default();
        let limits = DownloadLimits::default();
        let unavailable = || {
            PullFailure::Unavailable(ObjectUnavailable {
                object: order.root,
                holders_asked: tries.holders_asked(),
            })
        };
        let kept = claimed.manifest;
        let kept = kept.and_then(|bytes| VerifiedManifest::open(&order.root, &bytes).ok());
        let is_new = kept.is_none();
        let manifest = if let Some(manifest) = kept {
            manifest
        } else {
            let nodes = reach().await;
            let asked = tries.manifest(&order.root, nodes.as_ref(), limits.settings());
            let manifest = asked.await;
            manifest.ok_or_else(|| End::FailedEmpty(unavailable()))?
        };
        let files = match self.reserve(order, claimed.turn, &manifest).await? {
            Ok(files) => Arc::new(files),
            // One of two new files may be there, and its bytes do not count.
            Err(failure) if is_new => return Err(End::FailedEmpty(failure)),
            Err(failure) => return Err(End::Failed(failure)),
        };
        let missing = kept::missing_blocks(&files, &manifest).await;
        let missing = missing.map_err(|error| End::Failed(disk_failed(&error)))?;
        let mut sink = FileSink {
            files,
            disk: Arc::clone(&self.disk),
            manifest: *manifest.manifest(),
        };
        let object_len = manifest.manifest().object_len();
        if !missing.is_empty() {
            let nodes = reach().await;
            let ways = tries.ways(nodes.as_ref());
            let checked = Checked(manifest);
            let pulled = download(&order.root, &checked, &missing, &ways, &mut sink, &limits);
            pulled.await.map_err(|error| match error {
                DownloadError::Sink(error) => End::Failed(disk_failed(&error)),
                DownloadError::Unavailable(_) | DownloadError::Wanted(_) => {
                    End::Failed(unavailable())
                }
            })?;
        }
        let synced = sink.sync().await;
        synced.map_err(|error| End::Failed(disk_failed(&error)))?;
        Ok(object_len)
    }

    /// Makes room for the object of `manifest` under the cap, with its files. The inner error is
    /// the one of a file.
    async fn reserve(
        &self,
        order: &PullOrder,
        turn: i64,
        manifest: &VerifiedManifest,
    ) -> Result<Result<PartialFiles, PullFailure>, End> {
        let layout = *manifest.manifest();
        let needed = super::stored_bytes(layout.object_len(), layout.block_size())
            .ok_or(End::FailedEmpty(PullFailure::TooLong))?;
        let (order, manifest, cap) = (order.clone(), manifest.clone(), self.cap);
        let reserved = self.settle(move |store| {
            let make = || PartialFiles::open(&store.data_dir, &order.network, &order.root, &layout);
            let reserved = store.rows.reserve_pull(turn, &manifest, needed, cap, make);
            match reserved {
                Err(error) if is_of_files(&error) => Ok(Err(error)),
                reserved => reserved.map(Ok),
            }
        });
        match reserved.await {
            Ok(Reserved::Fits(files)) => Ok(Ok(files)),
            Ok(Reserved::OverCap { free }) => {
                Err(End::FailedEmpty(PullFailure::OverCap { needed, free }))
            }
            Ok(Reserved::Gone) => Err(End::Gone),
            Err(error) => Ok(Err(disk_failed(&error))),
        }
    }

    /// Writes how the pull `turn` of `order` ended. `None` when its row is gone.
    async fn end(
        &self,
        order: &PullOrder,
        turn: i64,
        ended: Result<u64, End>,
    ) -> Option<PullState> {
        let (state, is_written) = match ended {
            Ok(object_len) => {
                let held = self.settle(move |store| store.rows.hold_pull(turn));
                (PullState::Held { object_len }, held.await)
            }
            Err(End::Failed(failure)) => {
                let failed = self.settle(move |store| store.rows.fail_pull(turn, &failure));
                (PullState::Failed(failure), failed.await)
            }
            Err(End::FailedEmpty(failure)) => {
                let order = order.clone();
                let failed = self.settle(move |store| fail_empty(store, &order, turn, &failure));
                (PullState::Failed(failure), failed.await)
            }
            Err(End::Gone) => return None,
        };
        is_written.then_some(state)
    }

    /// Runs `work` until the database takes it: on a full disk no change of a row may go
    /// through. The first failure is logged, and the others come at every look.
    async fn settle<T: Send + 'static>(
        &self,
        work: impl Fn(&ObjectStore) -> Result<T, ObjectStoreError> + Clone + Send + 'static,
    ) -> T {
        let mut is_logged = false;
        loop {
            match self.on_store(work.clone()).await {
                Ok(done) => return done,
                Err(error) if !is_logged => {
                    tracing::warn!(
                        error = %chain_text(&error),
                        "the state of a pull was not written: the node tries again"
                    );
                    is_logged = true;
                }
                Err(_) => {}
            }
            sleep(LOOK_AGAIN).await;
        }
    }

    /// Runs `work` on a thread that may wait for the disk.
    async fn on_store<T: Send + 'static>(
        &self,
        work: impl FnOnce(&ObjectStore) -> Result<T, ObjectStoreError> + Send + 'static,
    ) -> Result<T, ObjectStoreError> {
        super::on_store(&self.store, work).await
    }
}

/// Ends the row of a pull that keeps nothing. Files that cannot be deleted keep their bytes.
fn fail_empty(
    store: &ObjectStore,
    order: &PullOrder,
    turn: i64,
    failure: &PullFailure,
) -> Result<bool, ObjectStoreError> {
    let delete = || {
        for path in files::of_object(&store.data_dir, &order.network, &order.root) {
            files::delete(&path)?;
        }
        Ok(())
    };
    match store.rows.fail_empty_pull(turn, failure, delete) {
        Err(error) if is_of_files(&error) => store.rows.fail_pull(turn, failure),
        ended => ended,
    }
}

/// Whether a file or a folder failed, and not the database. Another try would not change it.
const fn is_of_files(error: &ObjectStoreError) -> bool {
    matches!(
        error,
        ObjectStoreError::File { .. } | ObjectStoreError::Folder(_)
    )
}

/// Why a pull whose files cannot be used fails. The owner reads the cause in the log.
fn disk_failed(error: &(dyn std::error::Error + 'static)) -> PullFailure {
    tracing::warn!(error = %chain_text(error), "a pull could not use its files");
    PullFailure::Disk
}

#[cfg(test)]
mod row_tests;
#[cfg(test)]
mod tests;
