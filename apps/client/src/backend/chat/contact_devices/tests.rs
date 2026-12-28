// SPDX-License-Identifier: AGPL-3.0-only
//! The calls on the devices of a contact, on a real account handle over the
//! in-memory network of the account library. A change that is listed and ended
//! needs a contact that a node serves, so it is proven by the tests with a node
//! (`tests/chat_backend/contact_devices.rs`).

use std::rc::Rc;
use std::time::Duration;

use pigeon_sdk::test_support::OwnDeviceScene;
use pigeon_sdk::{AccountId, ContactDeviceChangeKind, Handle, HandleError, error::SdkError};
use tokio::sync::mpsc::{self, UnboundedReceiver};
use tokio::sync::oneshot;
use tokio::task::LocalSet;

use super::{contact_devices, end_contact_devices, kind_of, lines_fault};
use crate::backend::chat::account::recording::{account, own};
use crate::backend::chat::session::{ChatSession, Shared, SharedState, key_of};
use crate::backend::chat::thread::{ChatCommand, serve_one, shut_down};
use crate::backend::settings::LibrarySettings;
use crate::port::chat::{
    AccountKey, ChatEvent, DeviceLineId, DeviceLineKind, DeviceLinesFault, NotEnded,
};

/// The longest a test waits for what must come; the margin is for a loaded host.
const PATIENCE: Duration = Duration::from_secs(60);

/// How long a test waits to see that nothing comes.
const QUIET: Duration = Duration::from_millis(200);

/// A runtime of the chat that holds no account, and its events.
fn runtime() -> (SharedState, UnboundedReceiver<ChatEvent>) {
    let (events_out, events) = mpsc::unbounded_channel();
    let library = LibrarySettings::defaults().expect("the defaults are taken");
    (Shared::new(events_out, library), events)
}

/// Runs `test` on the account of a scene in a folder of its own.
fn with_account(test: impl AsyncFnOnce(Handle)) {
    let folder = tempfile::tempdir().expect("a folder for the profile");
    let scene = OwnDeviceScene::create(folder.path());
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("the test runtime starts");
    LocalSet::new().block_on(&runtime, async {
        test(scene.open().await.expect("the handle opens")).await;
    });
}

/// The account of a contact nothing is known of.
fn somebody() -> (AccountKey, AccountId) {
    let account = account(7);
    (key_of(&account), account)
}

#[test]
fn only_a_closed_account_is_closed_and_any_other_failure_is_a_list_that_was_not_read() {
    for error in [HandleError::Closed, HandleError::ActorPanicked] {
        assert_eq!(lines_fault(&error), DeviceLinesFault::Closed);
    }
    for error in [
        HandleError::Busy,
        HandleError::Sdk(SdkError::NothingReceived),
    ] {
        assert_eq!(lines_fault(&error), DeviceLinesFault::NotRead);
    }
}

#[test]
fn the_two_kinds_are_mapped() {
    let kinds = [
        ContactDeviceChangeKind::Removed,
        ContactDeviceChangeKind::Added,
    ];
    let told = [DeviceLineKind::Removed, DeviceLineKind::Added];
    assert_eq!(kinds.map(kind_of), told.map(Some));
}

#[test]
fn no_number_is_given_twice_in_a_run_also_over_two_accounts() {
    let (shared, _events) = runtime();
    let first = shared.borrow_mut().next_device_line();
    shared.borrow_mut().session = None;
    assert_ne!(shared.borrow_mut().next_device_line(), first);
}

#[test]
fn with_no_account_the_list_is_closed_and_nothing_ends() {
    with_account(async |handle| {
        let (shared, _events) = runtime();
        let closed = contact_devices(&shared, somebody().0).await;
        assert_eq!(closed, Err(DeviceLinesFault::Closed));
        let ended = end_contact_devices(&shared, DeviceLineId::new(1)).await;
        assert_eq!(ended, Err(NotEnded));
        assert!(handle.close().await.is_ok());
    });
}

#[test]
fn a_contact_that_the_runtime_does_not_hold_is_a_list_that_was_not_read_and_never_an_empty_one() {
    with_account(async |handle| {
        let (shared, _events) = runtime();
        let (key, account) = somebody();
        shared.borrow_mut().session = Some(ChatSession::new(handle, None, own(9)));
        let read = contact_devices(&shared, key).await;
        assert_eq!(read, Err(DeviceLinesFault::NotRead));

        // The control: the same account with nothing to tell is an empty list.
        if let Some(session) = shared.borrow_mut().session.as_mut() {
            session.accounts.hold(key, account);
        }
        assert_eq!(contact_devices(&shared, key).await, Ok(Vec::new()));
        shut_down(&shared).await;
    });
}

#[test]
fn a_number_that_no_list_gave_ends_nothing_and_a_closed_account_says_so() {
    with_account(async |handle| {
        let (shared, _events) = runtime();
        let (key, account) = somebody();
        let mut session = ChatSession::new(handle.clone(), None, own(9));
        session.accounts.hold(key, account);
        shared.borrow_mut().session = Some(session);
        assert_eq!(contact_devices(&shared, key).await, Ok(Vec::new()));
        let ended = end_contact_devices(&shared, DeviceLineId::new(1)).await;
        assert_eq!(ended, Err(NotEnded));

        assert!(handle.close().await.is_ok());
        let read = contact_devices(&shared, key).await;
        assert_eq!(read, Err(DeviceLinesFault::Closed));
        shut_down(&shared).await;
    });
}

#[test]
fn an_account_handed_over_with_no_node_tells_its_changes_and_stops_with_the_lock() {
    with_account(async |handle| {
        let (shared, mut events) = runtime();
        let (done, taken) = oneshot::channel();
        let adopt = ChatCommand::Adopt {
            handle,
            node: None,
            own: own(9),
            done,
        };
        let _ = serve_one(&shared, adopt).await;
        assert!(matches!(taken.await, Ok(Ok(()))));
        // The wake is ready at once, so no change before it is missed.
        let told = tokio::time::timeout(PATIENCE, events.recv()).await;
        assert_eq!(told, Ok(Some(ChatEvent::ContactDevicesChanged)));
        let more = tokio::time::timeout(QUIET, events.recv()).await;
        assert!(more.is_err(), "{more:?}");

        let (reply, locked) = oneshot::channel();
        let _ = serve_one(&shared, ChatCommand::Lock(reply)).await;
        assert!(locked.await.is_ok());
        assert_eq!(Rc::strong_count(&shared), 1, "a task goes on");
        assert!(events.try_recv().is_err());
    });
}
