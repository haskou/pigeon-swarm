// SPDX-License-Identifier: AGPL-3.0-only
//! a second task of the runtime keeps running while the reply derives the
//! keys. The window of the race is the length of the Argon2id run, so this
//! module derives at the product cost (`KdfCost::PRODUCTION`) and is in the
//! `argon2-heavy` group of `.config/nextest.toml` (rule R-REAL 6).

use pigeon_crypto::clock::Timer;
use pigeon_crypto::kdf::cost::KdfCost;
use pigeon_platform::timer::TokioTimer;

use super::*;

/// The real drafter, which counts how often a second task of the runtime ran
/// while the keys were derived: the ticks the ticker task made before and after
/// `MemoryDrafter::draft` (Argon2id at 256 MiB, about a second).
struct Observing {
    inner: MemoryDrafter,
    ticks: Arc<AtomicUsize>,
    ticks_during_draft: Mutex<Option<usize>>,
}

impl DeviceDrafter for Observing {
    fn draft(&self, seed: &ProvisionedSeed<'_>) -> Result<Box<dyn DeviceDraft>, DraftError> {
        let before = self.ticks.load(Ordering::SeqCst);
        let draft = self.inner.draft(seed)?;
        let after = self.ticks.load(Ordering::SeqCst);
        *self.ticks_during_draft.lock().unwrap() = Some(after - before);
        Ok(draft)
    }
}

/// A task that counts a tick every millisecond until it is aborted.
pub(in crate::linking_new_device) fn ticking(
    ticks: Arc<AtomicUsize>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            TokioTimer.sleep(Duration::from_millis(1)).await;
            ticks.fetch_add(1, Ordering::SeqCst);
        }
    })
}

/// the reply derives the keys with Argon2id, and a second task of the same
/// runtime keeps running meanwhile. The runtime has one worker, the worst case:
/// a derivation that blocks the worker would leave the ticker without a thread
/// for the whole second it takes.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn a_second_task_keeps_running_while_the_reply_derives_the_keys() {
    let ticks = Arc::new(AtomicUsize::new(0));
    let environment = drafter_environment().with_kdf_cost(KdfCost::PRODUCTION);
    let drafter = Arc::new(Observing {
        inner: MemoryDrafter::new(PASSWORD, environment).unwrap(),
        ticks: Arc::clone(&ticks),
        ticks_during_draft: Mutex::new(None),
    });
    let scene = Scene::confirmed().await;
    let ticker = ticking(Arc::clone(&ticks));
    TokioTimer.sleep(Duration::from_millis(50)).await;
    assert!(
        ticks.load(Ordering::SeqCst) > 0,
        "the ticker runs before the reply starts"
    );

    let task_drafter = Arc::clone(&drafter);
    let (_scene, outcome) = tokio::spawn(async move {
        let mut scene = scene;
        let nodes = scene.world.nodes();
        let outcome = scene
            .linking
            .send_reply(&Libp2pConnector, &*task_drafter, &nodes)
            .await;
        (scene, outcome)
    })
    .await
    .unwrap();
    ticker.abort();

    assert_eq!(outcome, Ok(ReplyOutcome::Sent));
    let during = drafter
        .ticks_during_draft
        .lock()
        .unwrap()
        .expect("the reply made a draft");
    assert!(
        during >= MIN_TICKS_DURING_DRAFT,
        "the second task made {during} ticks while the keys were derived"
    );
}

/// A derivation of about a second lets a ticker of one tick per millisecond
/// count hundreds; a derivation that holds the only worker lets it count none.
pub(in crate::linking_new_device) const MIN_TICKS_DURING_DRAFT: usize = 5;
