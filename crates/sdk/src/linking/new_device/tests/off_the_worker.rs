// SPDX-License-Identifier: AGPL-3.0-only
//! `draft_off_the_worker` on each kind of runtime (card PS-740, review SL-PS711
//! F7 finding 1): it hands the worker over only where a worker can be handed
//! over, and runs the call in place where it cannot. The drafter is scripted:
//! it makes no key, it returns a fixed result and records where it ran. The
//! real Argon2id derivation is covered by `tests/it/linking_new_device`.

use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, ThreadId},
    time::Duration,
};

use pigeon_crypto::seed::Seed;
use pigeon_platform::clock::{Clock as _, SystemClock};
use tokio::runtime::Handle;

use super::super::{
    DeviceDraft, DeviceDrafter, DraftError, ProvisionedSeed, draft::draft_off_the_worker,
};

/// The longest the scripted drafter waits for the second task.
const WAIT_FOR_SECOND_TASK: Duration = Duration::from_secs(5);

/// A drafter that returns [`DraftError`] and records the thread it ran on and
/// whether the flag of a second task was set while it ran.
struct Scripted {
    ran_on: Mutex<Option<ThreadId>>,
    second_task_ran: AtomicBool,
    second_task: Arc<AtomicBool>,
    wait_for_second_task: bool,
}

impl Scripted {
    fn new(wait_for_second_task: bool) -> Self {
        Self {
            ran_on: Mutex::new(None),
            second_task_ran: AtomicBool::new(false),
            second_task: Arc::new(AtomicBool::new(false)),
            wait_for_second_task,
        }
    }

    fn ran_on(&self) -> Option<ThreadId> {
        *self.ran_on.lock().expect("lock")
    }
}

impl DeviceDrafter for Scripted {
    fn draft(&self, _seed: &ProvisionedSeed<'_>) -> Result<Box<dyn DeviceDraft>, DraftError> {
        *self.ran_on.lock().expect("lock") = Some(thread::current().id());
        if self.wait_for_second_task {
            let deadline = SystemClock.now() + WAIT_FOR_SECOND_TASK;
            while !self.second_task.load(Ordering::SeqCst) && SystemClock.now() < deadline {
                thread::sleep(Duration::from_millis(1));
            }
            self.second_task_ran
                .store(self.second_task.load(Ordering::SeqCst), Ordering::SeqCst);
        }
        Err(DraftError)
    }
}

/// A seed of the right shape; the scripted drafter never reads it.
fn seed() -> Seed {
    Seed::from_provisioning(&[b'a'; 64]).expect("a well-formed seed")
}

#[tokio::test]
async fn draft_runs_in_place_on_a_current_thread_runtime() {
    let drafter = Scripted::new(false);

    let result = draft_off_the_worker(&drafter, &ProvisionedSeed::new(&seed()));

    assert!(
        matches!(result, Err(DraftError)),
        "the fixed result passes through"
    );
    assert_eq!(drafter.ran_on(), Some(thread::current().id()));
}

#[test]
fn draft_runs_in_place_without_a_runtime() {
    assert!(Handle::try_current().is_err(), "the test has no runtime");
    let drafter = Scripted::new(false);

    let result = draft_off_the_worker(&drafter, &ProvisionedSeed::new(&seed()));

    assert!(
        matches!(result, Err(DraftError)),
        "the fixed result passes through"
    );
    assert_eq!(drafter.ran_on(), Some(thread::current().id()));
}

/// One worker is the worst case: the second task can run only if the call
/// hands the worker over. The second task is spawned from the task that makes
/// the draft, so it waits in that worker's own queue and no other worker
/// steals it.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn draft_hands_the_worker_over_on_a_multi_thread_runtime() {
    let drafter = Arc::new(Scripted::new(true));
    let task_drafter = Arc::clone(&drafter);

    let result = tokio::spawn(async move {
        let flag = Arc::clone(&task_drafter.second_task);
        tokio::spawn(async move { flag.store(true, Ordering::SeqCst) });
        draft_off_the_worker(&*task_drafter, &ProvisionedSeed::new(&seed()))
    })
    .await
    .expect("the task did not panic");

    assert!(
        matches!(result, Err(DraftError)),
        "the fixed result passes through"
    );
    assert!(
        drafter.second_task_ran.load(Ordering::SeqCst),
        "a second task ran while the draft was made"
    );
}
