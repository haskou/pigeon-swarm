// SPDX-License-Identifier: AGPL-3.0-only
//! The wipe of the linking erases the draft off the runtime worker (ADR 0025 R19): `erase` of
//! a draft may remove files and call the key store, so a second task of the same runtime keeps
//! running while it does. The runtime has one worker, the worst case: an erase that runs on
//! that worker leaves the ticker without a thread for as long as the erase takes.
//!
//! The draft is the real in-memory draft of `MemoryDrafter` behind a wrapper whose `erase`
//! blocks its thread until the ticker has signalled [`MIN_TICKS_DURING_DRAFT`] ticks (a bound
//! ends the wait if it never does), as a removal of files blocks until the disk answers.

use std::sync::{
    Arc, Mutex,
    mpsc::{self, Receiver, Sender},
};

use pigeon_crypto::clock::Timer;
use pigeon_platform::timer::TokioTimer;
use pigeon_sdk::linking::{
    DeviceDraft, DeviceDrafter, DraftError, DraftMailboxes, ProvisionedSeed,
};

use super::memory_draft::{Capturing, race::MIN_TICKS_DURING_DRAFT, replied_in_a_task};
use super::*;

/// The longest the wrapped `erase` waits for one tick: a ticker that has a thread signals one
/// every millisecond, so only a ticker without a thread runs into it.
const ERASE_WAITS_FOR_A_TICK: Duration = Duration::from_secs(5);

/// The ticks of the ticker, one `()` each.
type Ticks = Arc<Mutex<Receiver<()>>>;

/// The ticks that the ticker signalled during the first `erase` of the draft, up to
/// [`MIN_TICKS_DURING_DRAFT`].
type ErasedWith = Arc<Mutex<Option<usize>>>;

/// The real drafter whose drafts block in `erase` until a second task has ticked.
struct BlockingErase {
    inner: Arc<Capturing>,
    ticks: Ticks,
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
    ticks: Ticks,
    ticks_during_erase: ErasedWith,
}

/// A task that signals a tick every millisecond until the receiver is gone or it is aborted.
fn ticking(tick: Sender<()>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        while tick.send(()).is_ok() {
            TokioTimer.sleep(Duration::from_millis(1)).await;
        }
    })
}

impl DeviceDraft for BlockingDraft {
    fn device_key(&self) -> pigeon_sdk::DeviceAuthPublicKey {
        self.inner.device_key()
    }

    fn mailboxes(&self) -> &DraftMailboxes {
        self.inner.mailboxes()
    }

    fn erase(&mut self) {
        let ticks = self.ticks.lock().unwrap();
        while ticks.try_recv().is_ok() {}
        let during = (0..MIN_TICKS_DURING_DRAFT)
            .take_while(|_| ticks.recv_timeout(ERASE_WAITS_FOR_A_TICK).is_ok())
            .count();
        drop(ticks);
        self.inner.erase();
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
    let (tick, ticks) = mpsc::channel();
    let ticks: Ticks = Arc::new(Mutex::new(ticks));
    let ticks_during_erase: ErasedWith = Arc::default();
    let drafter = Arc::new(BlockingErase {
        inner: Capturing::new(),
        ticks: Arc::clone(&ticks),
        ticks_during_erase: Arc::clone(&ticks_during_erase),
    });
    let scene = replied_in_a_task(Scene::confirmed().await, &drafter).await;
    let ticker = ticking(tick);
    TokioTimer.sleep(Duration::from_millis(50)).await;
    assert!(
        ticks.lock().unwrap().try_recv().is_ok(),
        "the ticker runs before the wipe starts"
    );
    scene.linking.cancel_handle().cancel();

    let (scene, end) = tokio::spawn(async move {
        let mut scene = scene;
        let end = scene.linking.wait(&crate::support::connector()).await;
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
