// SPDX-License-Identifier: AGPL-3.0-only
//! The notices of a real account of the account library, over its in-memory
//! network: what is read, when the wait ends, and what an answer leaves in the
//! profile. The profile and the signed lists are the library's own.

use std::cell::{Cell, RefCell};
use std::pin::pin;
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use pigeon_sdk::test_support::OwnDeviceScene;
use pigeon_sdk::{
    Handle, HandleError, NetworkNodes, OwnDeviceRow, RecheckSettings, error::SdkError,
};
use tokio::task::LocalSet;

use crate::backend::chat::{BUSY_PAUSE, Commands};
use crate::backend::connector::public_network;

use super::{
    AnswerFault, Closed, NotRead, OwnAnswer, OwnChange, OwnChangeId, OwnChangeKind, OwnChanges,
    OwnDeviceNoticeKind, OwnNotices, ThisDevice, fault_of, kind_of, taken,
};

/// The longest a test waits for what must come. The re-check of the library
/// runs on a paused clock, so it comes within milliseconds; the margin is for a
/// loaded host.
const PATIENCE: Duration = Duration::from_secs(60);

/// The node of the account: the library reads it as a name only.
const NODE: &str = "/ip4/127.0.0.1/tcp/4003";

/// The time the scene runs at, in Unix seconds.
const SCENE_CLOCK: u64 = 1_800_000_000;

/// How long a test waits to see that nothing comes.
const QUIET: Duration = Duration::from_millis(500);

/// The scene of an account, and every session a test opened on it.
struct Scene {
    library: OwnDeviceScene,
    opened: RefCell<Vec<Handle>>,
}

impl Scene {
    /// Opens the account. The session is closed after the test at the latest.
    async fn open(&self) -> Handle {
        let handle = self.library.open().await.expect("the handle opens");
        self.opened.borrow_mut().push(handle.clone());
        handle
    }
}

/// Runs `test` on the scene of an account in a folder of its own, and then
/// waits until the owner thread of every session has ended: the database
/// library frees its state when the process exits, and a thread that still
/// uses it would crash the test.
fn with_scene(test: impl AsyncFnOnce(&Scene)) {
    let folder = tempfile::tempdir().expect("a folder for the profile");
    let scene = Scene {
        library: OwnDeviceScene::create(folder.path()),
        opened: RefCell::default(),
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("the test runtime starts");
    LocalSet::new().block_on(&runtime, async {
        test(&scene).await;
        for handle in scene.opened.take() {
            assert!(handle.close().await.is_ok());
        }
    });
}

/// The account of `scene`, open, and the notices that hold it.
async fn opened(scene: &Scene) -> (Handle, OwnNotices) {
    let handle = scene.open().await;
    let notices = OwnNotices::default();
    notices.hold(&handle);
    (handle, notices)
}

/// The directory of the account serves the list `serve` names, and the re-check
/// of the own list starts: its first check finds it.
async fn change(handle: &Handle, scene: &Scene, serve: fn(&OwnDeviceScene)) {
    serve(&scene.library);
    let network = public_network().expect("the public network id is valid");
    let networks = vec![NetworkNodes::new(network, vec![NODE.to_owned()])];
    let started = handle.start_own_list_recheck(networks, RecheckSettings::default());
    assert!(started.await.is_ok());
}

/// The next read of `notices`, which must come.
async fn next(notices: &OwnNotices) -> OwnChanges {
    tokio::time::timeout(PATIENCE, notices.next())
        .await
        .expect("the wait ended in time")
        .expect("the account is open")
}

/// Waits until `notices` list a change.
async fn listed(notices: &OwnNotices) -> OwnChanges {
    loop {
        let read = next(notices).await;
        if read.changes.as_ref().is_ok_and(|all| !all.is_empty()) {
            return read;
        }
    }
}

/// Waits until `notices` say that this device was removed. That comes with no
/// list: the read after it has the changes.
async fn removed(notices: &OwnNotices) -> OwnChanges {
    loop {
        let read = next(notices).await;
        if read.this_device == Ok(ThisDevice::Removed) {
            assert_eq!(read.changes, Err(NotRead));
            return notices.read().await;
        }
    }
}

/// The one change of `read`.
fn the_change(read: &OwnChanges) -> OwnChange {
    match read.changes.as_deref() {
        Ok([change]) => change.clone(),
        other => panic!("not one change: {other:?}"),
    }
}

fn kinds(change: &OwnChange) -> Vec<OwnChangeKind> {
    change.parts().iter().map(|part| part.kind).collect()
}

#[test]
fn the_six_kinds_are_mapped() {
    for (of_the_library, of_the_port) in [
        (OwnDeviceNoticeKind::DeviceAdded, OwnChangeKind::DeviceAdded),
        (
            OwnDeviceNoticeKind::DeviceAddedAndRemoved,
            OwnChangeKind::DeviceAddedAndRemoved,
        ),
        (
            OwnDeviceNoticeKind::SiblingRemoved,
            OwnChangeKind::SiblingRemoved,
        ),
        (
            OwnDeviceNoticeKind::ThisDeviceRemoved,
            OwnChangeKind::ThisDeviceRemoved,
        ),
        (
            OwnDeviceNoticeKind::ThisDeviceDisplaced,
            OwnChangeKind::ThisDeviceDisplaced,
        ),
        (
            OwnDeviceNoticeKind::ObservationFull,
            OwnChangeKind::ObservationFull,
        ),
    ] {
        assert_eq!(kind_of(of_the_library), of_the_port);
    }
}

#[test]
fn a_change_while_the_app_is_open_ends_the_wait_with_the_whole_list() {
    with_scene(async |scene| {
        let (handle, notices) = opened(scene).await;
        // The first wait ends at once, with what the profile has now.
        let read = next(&notices).await;
        assert_eq!(read.this_device, Ok(ThisDevice::InAccount));
        assert_eq!(read.changes, Ok(Vec::new()));

        change(
            &handle,
            scene,
            OwnDeviceScene::serve_list_that_adds_a_device,
        )
        .await;
        let found = the_change(&listed(&notices).await);
        assert_eq!(kinds(&found), [OwnChangeKind::DeviceAdded]);
        let [part] = found.parts() else {
            panic!("{found:?}")
        };
        assert!(
            part.fingerprint.is_some() && part.count.is_none(),
            "{part:?}"
        );
        // Every read gives the change the same number.
        assert_eq!(the_change(&notices.read().await).id(), found.id());
    });
}

#[test]
fn a_change_between_the_list_and_the_first_wait_is_not_lost() {
    with_scene(async |scene| {
        let (handle, notices) = opened(scene).await;
        // The list the unlock reads is empty.
        assert_eq!(notices.read().await.changes, Ok(Vec::new()));
        // The change is stored before the app waits for the first time.
        let mut stored = handle.own_device_notice_wake();
        assert_eq!(stored.next().await, Some(()));
        change(
            &handle,
            scene,
            OwnDeviceScene::serve_list_that_adds_a_device,
        )
        .await;
        let woken = tokio::time::timeout(PATIENCE, stored.next()).await;
        assert_eq!(woken.expect("the change is stored in time"), Some(()));

        let found = the_change(&next(&notices).await);
        assert_eq!(kinds(&found), [OwnChangeKind::DeviceAdded]);
    });
}

#[test]
fn a_removal_while_open_is_reported_and_its_change_waits_at_the_next_open() {
    with_scene(async |scene| {
        let (handle, notices) = opened(scene).await;
        change(
            &handle,
            scene,
            OwnDeviceScene::serve_list_that_removes_this_device,
        )
        .await;
        let read = removed(&notices).await;
        assert_eq!(read.this_device, Ok(ThisDevice::Removed));
        let found = the_change(&read);
        assert_eq!(found.worst(), Some(OwnChangeKind::ThisDeviceRemoved));
        // The app closes before any answer.
        notices.forget();
        assert!(handle.close().await.is_ok());

        let (handle, notices) = opened(scene).await;
        let again = notices.read().await;
        assert_eq!(again.this_device, Ok(ThisDevice::Removed));
        let kept = the_change(&again);
        assert_eq!(kept.parts(), found.parts());
        // Answered, it does not come back.
        let answered = notices.answer(kept.id(), OwnAnswer::NotMine).await;
        assert_eq!(answered, Ok(()));
        assert_eq!(notices.read().await.changes, Ok(Vec::new()));
        notices.forget();
        assert!(handle.close().await.is_ok());
        let (_handle, notices) = opened(scene).await;
        let last = notices.read().await;
        assert_eq!(last.changes, Ok(Vec::new()));
        // The device is a removed one all the same.
        assert_eq!(last.this_device, Ok(ThisDevice::Removed));
    });
}

#[test]
fn an_answer_for_a_change_that_waits_no_more_says_so() {
    with_scene(async |scene| {
        let (handle, notices) = opened(scene).await;
        change(
            &handle,
            scene,
            OwnDeviceScene::serve_list_that_adds_a_device,
        )
        .await;
        let found = the_change(&listed(&notices).await).id();
        assert_eq!(notices.answer(found, OwnAnswer::Mine).await, Ok(()));
        // The first answer stands, whatever the second one says.
        assert_eq!(
            notices.answer(found, OwnAnswer::NotMine).await,
            Err(AnswerFault::Gone)
        );
        // After the next read the number stands for nothing.
        assert_eq!(notices.read().await.changes, Ok(Vec::new()));
        assert_eq!(
            notices.answer(found, OwnAnswer::NotMine).await,
            Err(AnswerFault::Gone)
        );
    });
}

#[test]
fn an_answer_that_is_not_saved_says_so_and_the_change_waits_at_the_next_open() {
    with_scene(async |scene| {
        let (handle, notices) = opened(scene).await;
        change(
            &handle,
            scene,
            OwnDeviceScene::serve_list_that_adds_a_device,
        )
        .await;
        let found = the_change(&listed(&notices).await);
        // The session ends under the notice: nothing can be written.
        assert!(handle.close().await.is_ok());
        assert_eq!(
            notices.answer(found.id(), OwnAnswer::Mine).await,
            Err(AnswerFault::NotSaved)
        );
        let (_handle, notices) = opened(scene).await;
        let kept = the_change(&notices.read().await);
        assert_eq!(kept.parts(), found.parts());
    });
}

#[test]
fn with_no_open_account_nothing_is_read_and_no_wait_goes_on() {
    with_scene(async |scene| {
        let none = OwnNotices::default();
        assert_eq!(none.read().await, OwnChanges::NOT_READ);
        assert_eq!(none.next().await, None);

        let (handle, notices) = opened(scene).await;
        assert!(notices.next().await.is_some());
        // A wait that runs when the account closes ends.
        let waiting = notices.clone();
        let wait = tokio::task::spawn_local(async move { waiting.next().await });
        tokio::time::sleep(QUIET).await;
        assert!(!wait.is_finished(), "the wait ended with no change");
        notices.forget();
        assert!(handle.close().await.is_ok());
        let ended = tokio::time::timeout(PATIENCE, wait).await;
        let ended = ended.expect("the wait ended in time");
        assert_eq!(ended.expect("the wait did not fail"), None);
        assert_eq!(notices.read().await, OwnChanges::NOT_READ);
        let answer = notices.answer(OwnChangeId::new(1), OwnAnswer::Mine);
        assert_eq!(answer.await, Err(AnswerFault::NotSaved));
    });
}

#[test]
fn only_what_the_person_asks_for_ends_a_quiet_read_of_the_inbox() {
    with_scene(async |scene| {
        let handle = scene.open().await;
        let commands = Commands::default();
        let notices = OwnNotices::counted_in(commands.clone());
        notices.hold(&handle);
        let held = notices.held().expect("the account is held");
        let mut context = Context::from_waker(Waker::noop());
        // Every call below waits for this turn, so it runs until it is given
        // back.
        let turn = held.turn.lock().await;
        let mut by_itself = pin!(notices.next());
        assert!(by_itself.as_mut().poll(&mut context).is_pending());
        assert!(!commands.any_runs(), "a change by itself was counted");
        {
            let mut read = pin!(notices.read());
            assert!(read.as_mut().poll(&mut context).is_pending());
            assert!(commands.any_runs(), "a read was not counted");
        }
        assert!(!commands.any_runs());
        let mut answer = pin!(notices.answer(OwnChangeId::new(1), OwnAnswer::Mine));
        assert!(answer.as_mut().poll(&mut context).is_pending());
        assert!(commands.any_runs(), "an answer was not counted");
        drop(turn);
        // Either can get the turn first, so both run.
        let (told, answered) = tokio::join!(by_itself, answer.as_mut());
        assert!(told.is_some());
        assert_eq!(answered, Err(AnswerFault::Gone));
        assert!(!commands.any_runs());
    });
}

#[test]
fn a_removal_is_told_while_an_answer_still_waits() {
    with_scene(async |scene| {
        let (handle, notices) = opened(scene).await;
        let held = notices.held().expect("the account is held");
        // An answer holds the turn for as long as the command before it runs.
        let turn = held.turn.lock().await;
        let mut told = pin!(notices.next());
        let early = tokio::time::timeout(QUIET, told.as_mut()).await;
        assert!(early.is_err(), "the list was read beside an answer");
        change(
            &handle,
            scene,
            OwnDeviceScene::serve_list_that_removes_this_device,
        )
        .await;
        let read = tokio::time::timeout(Duration::from_secs(5), told)
            .await
            .expect("the removal waited for the answer")
            .expect("the account is open");
        assert_eq!(read.this_device, Ok(ThisDevice::Removed));
        assert_eq!(read.changes, Err(NotRead));
        drop(turn);
    });
}

#[test]
fn a_refused_list_is_a_fault_and_no_empty_list() {
    let refused = HandleError::Sdk(SdkError::NothingReceived);
    assert_eq!(fault_of(&refused), Ok(NotRead));
    assert_eq!(fault_of(&HandleError::Closed), Err(Closed));
}

/// Fills the queue of the account of `handle`: its owner thread serves more
/// slowly than the calls are made. The answers must be kept, so no call leaves
/// the queue early.
fn fill(handle: &Handle) -> Vec<impl Future<Output = Result<Vec<OwnDeviceRow>, HandleError>>> {
    let mut context = Context::from_waker(Waker::noop());
    let mut asked = Vec::new();
    loop {
        let mut call = Box::pin(handle.own_devices());
        match call.as_mut().poll(&mut context) {
            Poll::Ready(Err(HandleError::Busy)) => return asked,
            Poll::Ready(_) | Poll::Pending => asked.push(call),
        }
    }
}

#[test]
fn a_read_that_meets_a_full_queue_asks_again_and_is_no_fault() {
    with_scene(async |scene| {
        let (handle, notices) = opened(scene).await;
        change(
            &handle,
            scene,
            OwnDeviceScene::serve_list_that_removes_this_device,
        )
        .await;
        let found = the_change(&removed(&notices).await);
        for woken in [false, true] {
            let full = fill(&handle);
            let read = if woken {
                // A new hold has a new wake, whose first wait ends at once.
                notices.hold(&handle);
                next(&notices).await
            } else {
                notices.read().await
            };
            assert_eq!(read.this_device, Ok(ThisDevice::Removed), "{woken}");
            if woken {
                assert_eq!(read.changes, Err(NotRead));
            } else {
                assert_eq!(the_change(&read).parts(), found.parts());
            }
            drop(full);
        }
    });
}

#[test]
fn a_removal_is_told_before_the_calls_that_are_asked_after_its_read() {
    with_scene(async |scene| {
        let (handle, notices) = opened(scene).await;
        change(
            &handle,
            scene,
            OwnDeviceScene::serve_list_that_removes_this_device,
        )
        .await;
        removed(&notices).await;
        // A new hold has a new wake, whose first wait ends at once.
        notices.hold(&handle);
        let mut told = pin!(notices.next());
        let mut context = Context::from_waker(Waker::noop());
        // The state is asked for now, and the rest of the queue fills after it.
        assert!(told.as_mut().poll(&mut context).is_pending());
        let mut later = Box::pin(async {
            for call in fill(&handle) {
                assert!(call.await.is_ok());
            }
        });
        let first = std::future::poll_fn(|context| {
            if let Poll::Ready(read) = told.as_mut().poll(context) {
                return Poll::Ready(read);
            }
            match later.as_mut().poll(context) {
                Poll::Ready(()) => panic!("the removal waited for the later calls"),
                Poll::Pending => Poll::Pending,
            }
        })
        .await;
        let expected = OwnChanges {
            this_device: Ok(ThisDevice::Removed),
            changes: Err(NotRead),
        };
        assert_eq!(first, Some(expected));
        later.await;
    });
}

#[test]
fn an_answer_that_meets_a_full_queue_is_stored() {
    with_scene(async |scene| {
        let (handle, notices) = opened(scene).await;
        change(
            &handle,
            scene,
            OwnDeviceScene::serve_list_that_adds_a_device,
        )
        .await;
        let found = the_change(&listed(&notices).await);
        let full = fill(&handle);
        let answered = notices.answer(found.id(), OwnAnswer::NotMine).await;
        assert_eq!(answered, Ok(()));
        drop(full);
        assert_eq!(notices.read().await.changes, Ok(Vec::new()));
    });
}

#[test]
fn a_close_ends_a_read_that_met_a_full_queue() {
    with_scene(async |scene| {
        let (handle, notices) = opened(scene).await;
        let full = fill(&handle);
        let mut read = pin!(notices.read());
        let mut context = Context::from_waker(Waker::noop());
        assert!(read.as_mut().poll(&mut context).is_pending());
        assert!(handle.close().await.is_ok());
        drop(full);
        let ended = tokio::time::timeout(PATIENCE, read).await;
        assert_eq!(ended.expect("the read ended"), OwnChanges::NOT_READ);
    });
}

#[test]
fn a_call_is_made_again_only_while_the_queue_is_full() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("the test runtime starts");
    let made = Cell::new(0);
    let begun = Instant::now();
    let answer = runtime.block_on(taken(|| {
        made.set(made.get() + 1);
        let call = made.get();
        async move {
            if call < 3 {
                Err(HandleError::Busy)
            } else {
                Ok(call)
            }
        }
    }));
    assert!(matches!(answer, Ok(3)), "{answer:?}");
    assert!(begun.elapsed() >= BUSY_PAUSE * 2);
    // Every other error is the answer, the close among them.
    made.set(0);
    let answer: Result<(), _> = runtime.block_on(taken(|| {
        made.set(made.get() + 1);
        async { Err(HandleError::Closed) }
    }));
    assert!(matches!(answer, Err(HandleError::Closed)), "{answer:?}");
    assert_eq!(made.get(), 1);
}

#[test]
fn a_change_carries_the_fingerprint_of_its_device_and_the_time_it_was_seen() {
    with_scene(async |scene| {
        let (handle, notices) = opened(scene).await;
        change(
            &handle,
            scene,
            OwnDeviceScene::serve_list_that_removes_this_device,
        )
        .await;
        let found = the_change(&removed(&notices).await);
        // The list of the devices has the removed one. It has no row for an
        // added one before the account holds the new list.
        let rows = handle.own_devices().await.expect("the devices are read");
        let removed: Vec<String> = rows
            .iter()
            .filter(|row| row.is_this_device())
            .map(|row| row.fingerprint().to_string())
            .collect();
        assert_eq!(removed.len(), 1);
        for part in found.parts() {
            let shown = part.fingerprint.as_ref().expect("a device is named");
            let is_the_removed = part.kind == OwnChangeKind::ThisDeviceRemoved;
            assert_eq!(removed[0] == shown.text(), is_the_removed, "{part:?}");
            assert_eq!(part.seen_unix_s, SCENE_CLOCK);
        }
    });
}

#[test]
fn a_read_under_way_gives_its_list_before_the_answer_is_stored() {
    with_scene(async |scene| {
        let (handle, notices) = opened(scene).await;
        change(
            &handle,
            scene,
            OwnDeviceScene::serve_list_that_adds_a_device,
        )
        .await;
        let found = the_change(&listed(&notices).await);
        // The read asks first. It has the turn while the answer is asked for.
        let mut read = pin!(notices.read());
        let mut context = Context::from_waker(Waker::noop());
        assert!(read.as_mut().poll(&mut context).is_pending());
        let mut answer = pin!(notices.answer(found.id(), OwnAnswer::Mine));
        let mut listed_first = None;
        // The answer is looked at first each time, so it would end first.
        let answered = std::future::poll_fn(|context| {
            if let Poll::Ready(answered) = answer.as_mut().poll(context) {
                return Poll::Ready(answered);
            }
            if listed_first.is_none()
                && let Poll::Ready(list) = read.as_mut().poll(context)
            {
                listed_first = Some(list);
            }
            Poll::Pending
        })
        .await;
        assert_eq!(answered, Ok(()));
        let list = listed_first.expect("the read ended before the answer");
        assert_eq!(the_change(&list), found);
        // A read asked for after it has no such change.
        assert_eq!(notices.read().await.changes, Ok(Vec::new()));
    });
}
