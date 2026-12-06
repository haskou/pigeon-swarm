// SPDX-License-Identifier: AGPL-3.0-only
//! `draft_off_the_worker` and `erase_off_the_worker` on each kind of runtime: they hand
//! the worker over only where a worker can be handed over, and run the call in place where
//! it cannot. The seed holder is scripted: it makes no key, it returns a fixed
//! result and records where it ran. The real Argon2id derivation is covered by
//! the `pigeon-sdk` tests of the linking.

use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, Sender},
    },
    thread::{self, ThreadId},
    time::Duration,
};

use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use tokio::runtime::Handle;

use super::{
    DraftError, NewDeviceDraft, SeedDraft, draft_off_the_worker, erase_off_the_worker,
    erase_then_end_session,
};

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
/// and whether a second task signalled while it ran.
struct Scripted {
    ran_on: Mutex<Option<ThreadId>>,
    second_task_ran: AtomicBool,
    second_task: Sender<()>,
    signal: Mutex<Receiver<()>>,
    wait_for_second_task: bool,
}

impl Scripted {
    fn new(wait_for_second_task: bool) -> Self {
        let (second_task, signal) = mpsc::channel();
        Self {
            ran_on: Mutex::new(None),
            second_task_ran: AtomicBool::new(false),
            second_task,
            signal: Mutex::new(signal),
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
            let signalled = self
                .signal
                .lock()
                .expect("lock")
                .recv_timeout(WAIT_FOR_SECOND_TASK)
                .is_ok();
            self.second_task_ran.store(signalled, Ordering::SeqCst);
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
        let signal = task_holder.second_task.clone();
        tokio::spawn(async move { signal.send(()) });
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

/// A draft whose erase records the thread it ran on, and waits for the signal of
/// a second task when it is told to (as the removal of a leftover file waits
/// for the disk).
struct Erasing {
    key: DeviceAuthPublicKey,
    ran_on: Option<ThreadId>,
    second_task: Sender<()>,
    signal: Mutex<Receiver<()>>,
    second_task_ran: bool,
    wait_for_second_task: bool,
}

impl Erasing {
    fn new(wait_for_second_task: bool) -> Self {
        let (second_task, signal) = mpsc::channel();
        Self {
            key: DeviceAuthPublicKey::stand_in().expect("a key nobody holds"),
            ran_on: None,
            second_task,
            signal: Mutex::new(signal),
            second_task_ran: false,
            wait_for_second_task,
        }
    }
}

impl NewDeviceDraft for Erasing {
    fn device_key(&self) -> &DeviceAuthPublicKey {
        &self.key
    }

    fn erase(&mut self) {
        self.ran_on = Some(thread::current().id());
        if self.wait_for_second_task {
            self.second_task_ran = self
                .signal
                .lock()
                .expect("lock")
                .recv_timeout(WAIT_FOR_SECOND_TASK)
                .is_ok();
        }
    }
}

#[tokio::test]
async fn erase_runs_in_place_on_a_current_thread_runtime() {
    let mut draft = Erasing::new(false);

    erase_off_the_worker(&mut draft);

    assert_eq!(draft.ran_on, Some(thread::current().id()));
}

/// One worker is the worst case, as for the draft: the second task runs only
/// if the erase hands the worker over.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn erase_hands_the_worker_over_on_a_multi_thread_runtime() {
    let draft = tokio::spawn(async move {
        let mut draft = Erasing::new(true);
        let signal = draft.second_task.clone();
        tokio::spawn(async move { signal.send(()) });
        erase_off_the_worker(&mut draft);
        draft
    })
    .await
    .expect("the task did not panic");

    assert!(
        draft.second_task_ran,
        "a second task ran while the draft was erased"
    );
}

/// A draft that writes `erase` to a log shared with the session closure.
struct Logging {
    key: DeviceAuthPublicKey,
    log: Arc<Mutex<Vec<&'static str>>>,
}

impl NewDeviceDraft for Logging {
    fn device_key(&self) -> &DeviceAuthPublicKey {
        &self.key
    }

    fn erase(&mut self) {
        self.log.lock().expect("lock").push("erase");
    }
}

fn logging() -> (Logging, Arc<Mutex<Vec<&'static str>>>) {
    let log = Arc::new(Mutex::new(Vec::new()));
    let draft = Logging {
        key: DeviceAuthPublicKey::stand_in().expect("a key nobody holds"),
        log: Arc::clone(&log),
    };
    (draft, log)
}

/// The session ends after the erase, never before it, and each happens once.
#[test]
fn the_draft_is_erased_and_then_the_session_ends() {
    let (mut draft, log) = logging();
    let session_log = Arc::clone(&log);

    erase_then_end_session(Some(&mut draft), move || {
        session_log.lock().expect("lock").push("end");
    });

    assert_eq!(*log.lock().expect("lock"), ["erase", "end"]);
}

/// No draft was made yet (the wipe came before the keys): the session still ends.
#[test]
fn the_session_ends_when_there_is_no_draft_to_erase() {
    let ended = AtomicBool::new(false);

    erase_then_end_session(None::<&mut Logging>, || ended.store(true, Ordering::SeqCst));

    assert!(ended.load(Ordering::SeqCst));
}
