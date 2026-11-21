// SPDX-License-Identifier: AGPL-3.0-only
//! `draft_off_the_worker` on each kind of runtime: it hands the worker over
//! only where a worker can be handed over, and runs the call in place where it
//! cannot. The seed holder is scripted: it makes no key, it returns a fixed
//! result and records where it ran. The real Argon2id derivation is covered by
//! the `pigeon-sdk` tests of the linking.

use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, ThreadId},
    time::{Duration, Instant},
};

use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use tokio::runtime::Handle;

use super::{DraftError, NewDeviceDraft, SeedDraft, draft_off_the_worker};

/// The longest the scripted holder waits for the second task.
const WAIT_FOR_SECOND_TASK: Duration = Duration::from_secs(5);

/// A draft that cannot exist: the scripted holder always fails.
enum NoDraft {}

impl NewDeviceDraft for NoDraft {
    fn device_key(&self) -> &DeviceAuthPublicKey {
        match *self {}
    }

    fn erase(&mut self) {
        match *self {}
    }
}

/// The drafter the scripted holder is handed; the holder never reads it.
struct Drafter;

/// A seed holder that returns [`DraftError`] and records the thread it ran on
/// and whether the flag of a second task was set while it ran.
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

impl SeedDraft<Drafter> for Scripted {
    type Draft = NoDraft;

    fn draft(&self, _drafter: &Drafter) -> Result<NoDraft, DraftError> {
        *self.ran_on.lock().expect("lock") = Some(thread::current().id());
        if self.wait_for_second_task {
            let deadline = Instant::now() + WAIT_FOR_SECOND_TASK;
            while !self.second_task.load(Ordering::SeqCst) && Instant::now() < deadline {
                thread::sleep(Duration::from_millis(1));
            }
            self.second_task_ran
                .store(self.second_task.load(Ordering::SeqCst), Ordering::SeqCst);
        }
        Err(DraftError)
    }
}

#[tokio::test]
async fn draft_runs_in_place_on_a_current_thread_runtime() {
    let holder = Scripted::new(false);

    let result = draft_off_the_worker(&holder, &Drafter);

    assert!(
        matches!(result, Err(DraftError)),
        "the fixed result passes through"
    );
    assert_eq!(holder.ran_on(), Some(thread::current().id()));
}

#[test]
fn draft_runs_in_place_without_a_runtime() {
    assert!(Handle::try_current().is_err(), "the test has no runtime");
    let holder = Scripted::new(false);

    let result = draft_off_the_worker(&holder, &Drafter);

    assert!(
        matches!(result, Err(DraftError)),
        "the fixed result passes through"
    );
    assert_eq!(holder.ran_on(), Some(thread::current().id()));
}

/// One worker is the worst case: the second task can run only if the call
/// hands the worker over. The second task is spawned from the task that makes
/// the draft, so it waits in that worker's own queue and no other worker
/// steals it.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn draft_hands_the_worker_over_on_a_multi_thread_runtime() {
    let holder = Arc::new(Scripted::new(true));
    let task_holder = Arc::clone(&holder);

    let result = tokio::spawn(async move {
        let flag = Arc::clone(&task_holder.second_task);
        tokio::spawn(async move { flag.store(true, Ordering::SeqCst) });
        draft_off_the_worker(&*task_holder, &Drafter)
    })
    .await
    .expect("the task did not panic");

    assert!(
        matches!(result, Err(DraftError)),
        "the fixed result passes through"
    );
    assert!(
        holder.second_task_ran.load(Ordering::SeqCst),
        "a second task ran while the draft was made"
    );
}
