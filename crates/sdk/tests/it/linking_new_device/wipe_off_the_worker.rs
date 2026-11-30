// SPDX-License-Identifier: AGPL-3.0-only
//! The wipe of the linking erases the draft off the runtime worker (ADR 0025 R19): `erase` of
//! a draft may remove files and call the key store, so a second task of the same runtime keeps
//! running while it does. The runtime has one worker, the worst case: an erase that runs on
//! that worker leaves the ticker without a thread for as long as the erase takes.
//!
//! The draft is the real in-memory draft of `MemoryDrafter` behind a wrapper whose `erase`
//! blocks its thread for a fixed time, as a removal of files does, and counts the ticks the
//! ticker made meanwhile.

use std::sync::{Arc, Mutex};

use pigeon_sdk::linking::{DeviceDraft, DeviceDrafter, DraftError, ProvisionedSeed};

use super::memory_draft::{
    Capturing,
    race::{MIN_TICKS_DURING_DRAFT, ticking},
    replied_in_a_task,
};
use super::*;

/// How long the wrapped `erase` blocks its thread: long enough for a ticker of one tick per
/// millisecond to count far more than [`MIN_TICKS_DURING_DRAFT`] when it has a thread.
const ERASE_BLOCKS_FOR: Duration = Duration::from_millis(200);

/// The ticks that the ticker made during the first `erase` of the draft.
type ErasedWith = Arc<Mutex<Option<usize>>>;

/// The real drafter whose drafts block in `erase` and count the ticks of a second task.
struct BlockingErase {
    inner: Arc<Capturing>,
    ticks: Arc<AtomicUsize>,
    ticks_during_erase: ErasedWith,
}

impl DeviceDrafter for BlockingErase {
    fn draft(&self, seed: &ProvisionedSeed<'_>) -> Result<Box<dyn DeviceDraft>, DraftError> {
        Ok(Box::new(BlockingDraft {
            inner: self.inner.draft(seed)?,
            ticks: Arc::clone(&self.ticks),
            ticks_during_erase: Arc::clone(&self.ticks_during_erase),
        }))
    }
}

struct BlockingDraft {
    inner: Box<dyn DeviceDraft>,
    ticks: Arc<AtomicUsize>,
    ticks_during_erase: ErasedWith,
}

impl DeviceDraft for BlockingDraft {
    fn device_key(&self) -> &DeviceAuthPublicKey {
        self.inner.device_key()
    }

    fn mailboxes(&self) -> &SharedVault {
        self.inner.mailboxes()
    }

    fn erase(&mut self) {
        let before = self.ticks.load(Ordering::SeqCst);
        std::thread::sleep(ERASE_BLOCKS_FOR);
        self.inner.erase();
        let during = self.ticks.load(Ordering::SeqCst) - before;
        self.ticks_during_erase
            .lock()
            .unwrap()
            .get_or_insert(during);
    }
}

/// A cancel in the wait wipes the linking, which erases the draft; a second task of the
/// runtime, which has one worker, keeps running while the erase blocks.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn a_second_task_keeps_running_while_the_wipe_erases_the_draft() {
    let ticks = Arc::new(AtomicUsize::new(0));
    let ticks_during_erase: ErasedWith = Arc::default();
    let drafter = Arc::new(BlockingErase {
        inner: Capturing::new(),
        ticks: Arc::clone(&ticks),
        ticks_during_erase: Arc::clone(&ticks_during_erase),
    });
    let scene = replied_in_a_task(Scene::confirmed().await, &drafter).await;
    let ticker = ticking(Arc::clone(&ticks));
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        ticks.load(Ordering::SeqCst) > 0,
        "the ticker runs before the wipe starts"
    );
    scene.linking.cancel_handle().cancel();

    let (scene, end) = tokio::spawn(async move {
        let mut scene = scene;
        let end = scene.linking.wait(&Libp2pConnector).await;
        (scene, end)
    })
    .await
    .unwrap();
    ticker.abort();

    assert_eq!(wiped_for(&end.unwrap()), WipeReason::Cancelled);
    assert!(!scene.linking.holds_secrets());
    let during = ticks_during_erase
        .lock()
        .unwrap()
        .expect("the wipe erased the draft");
    assert!(
        during >= MIN_TICKS_DURING_DRAFT,
        "the second task made {during} ticks while the wipe erased the draft"
    );
}
