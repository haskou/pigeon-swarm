// SPDX-License-Identifier: AGPL-3.0-only
//! The chat runtime on a real account handle, over the in-memory network of the account library:
//! a device that the account revokes while the app is open learns it at the next re-check of its
//! own device list, and the runtime tells the UI. The handle, its profile and the signed lists are
//! the library's own; only the transport is a double, and the scene gives the client no seed, key,
//! signer or permit.

use std::time::Duration;

use pigeon_sdk::handle::OwnDeviceChange;
use pigeon_sdk::test_support::OwnDeviceScene;
use pigeon_sdk::{Handle, OwnDeviceNoticeKind};
use tokio::sync::mpsc::{self, UnboundedReceiver};
use tokio::task::LocalSet;

use crate::backend::chat::account::recording::account;
use crate::backend::chat::calls::roles_of;
use crate::backend::chat::open::{begin, spawn_once, start_at};
use crate::backend::chat::reopen::Place;
use crate::backend::chat::session::{ChatSession, Shared, SharedState, key_of};
use crate::backend::chat::stored::own_person;
use crate::backend::chat::thread::shut_down;
use crate::backend::connector::public_network;
use crate::backend::settings::LibrarySettings;
use crate::port::chat::{ChatEvent, LinkState, StartFault};

/// The node of the account. The in-memory network proves the id it names. It is not in the form of
/// a saved node (`dns4`, not `dns`), so the start asks no real node whether it answers.
const NODE: &str =
    "/dns4/localhost/tcp/4003/p2p/12D3KooWD3eckifWpRn9wQpMG9R9hX3sD158z7EqHWmweQAJU5SA";

/// The period of a rotation tick that never comes within the test.
const NO_TICK: Duration = Duration::from_secs(3600);

/// How long the test waits to see that no event comes: the re-check of the handle runs on a paused
/// clock, so a check that was due would have come within a few milliseconds.
const QUIET: Duration = Duration::from_millis(500);

/// The longest the test waits for an event that must come. The re-check of the handle runs on a
/// paused clock, so it comes within milliseconds; the margin is for a loaded host.
const PATIENCE: Duration = Duration::from_secs(60);

/// Where the account opens.
fn place() -> Place {
    Place {
        network: public_network().expect("the public network id is valid"),
        roles: roles_of(NODE).expect("one node gives roles"),
        node: NODE.to_owned(),
    }
}

/// A runtime of the chat that holds `handle`, handed over and started as `start` starts it up to
/// the inbox loop.
async fn running(handle: &Handle) -> (SharedState, UnboundedReceiver<ChatEvent>) {
    let (events_out, events) = mpsc::unbounded_channel();
    let shared = Shared::new(
        events_out,
        LibrarySettings::defaults().expect("the defaults are taken"),
    );
    shared.borrow_mut().session = Some(ChatSession::new(
        handle.clone(),
        NODE.to_owned(),
        account(9),
    ));
    let place = place();
    let inbox = begin(&shared, handle, &place)
        .await
        .expect("the open works");
    let Place { network, roles, .. } = place;
    assert!(spawn_once(
        &shared, handle, &network, &roles, inbox, NO_TICK
    ));
    (shared, events)
}

/// The next event of `events`, or a failure after [`PATIENCE`].
async fn next(events: &mut UnboundedReceiver<ChatEvent>) -> ChatEvent {
    tokio::time::timeout(PATIENCE, events.recv())
        .await
        .expect("an event came in time")
        .expect("the runtime still sends events")
}

#[test]
fn a_revocation_while_the_app_is_open_reaches_the_runtime() {
    let folder = tempfile::tempdir().expect("a folder for the profile");
    let scene = OwnDeviceScene::create(folder.path());
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("the test runtime starts");
    LocalSet::new().block_on(&runtime, async {
        let handle = scene.open().await.expect("the handle opens");
        let (shared, mut events) = running(&handle).await;
        // The first check ran at the start and found no list. The directory serves the removing
        // list now, but the wait of the re-check has not passed: the runtime has nothing to tell.
        scene.serve_list_that_removes_this_device();
        assert!(
            tokio::time::timeout(QUIET, events.recv()).await.is_err(),
            "the runtime told the UI before the re-check ran"
        );
        scene.advance_recheck();

        assert_eq!(
            next(&mut events).await,
            ChatEvent::Link(LinkState::DeviceRemoved)
        );
        shut_down(&shared).await;
    });
}

/// Runs `test` on a runtime whose first check found no list, after a later check stored the removal
/// of this device. The runtime keeps the inbox it opened, so a start that comes now is refused by
/// nothing before it reads the person.
fn on_a_stored_removal(test: &impl AsyncFn(&Handle, &SharedState)) {
    let folder = tempfile::tempdir().expect("a folder for the profile");
    let scene = OwnDeviceScene::create(folder.path());
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("the test runtime starts");
    LocalSet::new().block_on(&runtime, async {
        let handle = scene.open().await.expect("the handle opens");
        let (shared, mut events) = running(&handle).await;
        scene.serve_list_that_removes_this_device();
        scene.advance_recheck();
        assert_eq!(
            next(&mut events).await,
            ChatEvent::Link(LinkState::DeviceRemoved)
        );
        test(&handle, &shared).await;
        shut_down(&shared).await;
    });
}

#[test]
fn a_start_that_finds_the_removal_after_the_inbox_opened_says_that_the_device_was_removed() {
    on_a_stored_removal(&async |handle, shared| {
        begin(shared, handle, &place())
            .await
            .expect("the steps before the person are not refused");
        let started = start_at(shared, handle, &place()).await;
        assert_eq!(started.err(), Some(StartFault::DeviceRemoved));
    });
}

#[test]
fn the_own_person_of_a_removed_device_is_read_without_a_username() {
    on_a_stored_removal(&async |_handle, shared| {
        let person = own_person(shared).await.expect("the person is read");
        assert_eq!(person.account, key_of(&account(9)));
        assert!(person.username.is_none());
    });
}

#[test]
fn a_device_added_while_the_app_is_open_wakes_the_app_and_does_not_end_the_runtime() {
    let folder = tempfile::tempdir().expect("a folder for the profile");
    let scene = OwnDeviceScene::create(folder.path());
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("the test runtime starts");
    LocalSet::new().block_on(&runtime, async {
        let handle = scene.open().await.expect("the handle opens");
        let mut wake = handle.own_device_notice_wake();
        assert_eq!(wake.next().await, Some(()), "a new wake is ready at once");
        let (shared, mut events) = running(&handle).await;
        // The first check ran at the start and found no list.
        assert_eq!(handle.own_device_notices().await.expect("the list"), []);

        scene.serve_list_that_adds_a_device();
        scene.advance_recheck();

        // The re-check ran: the wake comes, and the notice is listed.
        let woken = tokio::time::timeout(PATIENCE, wake.next()).await;
        assert_eq!(woken.expect("the wake came in time"), Some(()));
        let changes = handle.own_device_notices().await.expect("the list");
        let kinds: Vec<_> = changes
            .iter()
            .flat_map(OwnDeviceChange::notices)
            .map(|stored| stored.notice().kind())
            .collect();
        assert_eq!(kinds, [OwnDeviceNoticeKind::DeviceAdded]);
        // A device that was added is not a device that was removed: the runtime reads on.
        assert!(
            tokio::time::timeout(QUIET, events.recv()).await.is_err(),
            "the runtime told the UI of a removal for an added device"
        );
        shut_down(&shared).await;
    });
}
