// SPDX-License-Identifier: AGPL-3.0-only
//! What an unlock says of the changes of the own devices, on both backends of
//! the window and a real profile that the scene of the account library made.
//!
//! The scene makes its profile at the test cost of the password derivation,
//! which a product open refuses, so the backends start here with the
//! environment of the tests. No node answers in any of them.

use std::io::ErrorKind;
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::task::{Context, Waker};
use std::time::{Duration, Instant};

use pigeon_platform::clock::ManualClock;
use pigeon_platform::data_dir::private_tempdir;
use pigeon_platform::key_files::update_settings_file;
use pigeon_sdk::new_device_draft::ProfileEnvironment;
use pigeon_sdk::test_support::OwnDeviceScene;
use pigeon_sdk::{NetworkNodes, RecheckSettings};

use super::super::{Outlets, Reach, SdkFirstRunBackend, defaults_for_no_file, stored_node};
use crate::backend::chat::{self, ChatInbox, SdkChatBackend};
use crate::backend::connector::public_network;
use crate::model::first_run::notices::ANSWER_WAIT;
use crate::port::chat::SessionPort as _;
use crate::port::doubles::block_on;
use crate::port::first_run::{
    AccountNode, FirstRunBackend as _, OpenAppFault, PortFuture, ProfileStart, UnlockAnswer,
    UnlockPolicy,
};
use crate::port::notices::{
    NoticesBackend as _, OwnAnswer, OwnChange, OwnChangeKind, OwnChanges, ThisDevice,
};
use crate::secret::SecretText;

/// The password of the account of an [`OwnDeviceScene`].
const SCENE_PASSWORD: &str = "own device scene test password";

/// A time after every record of the scene, in Unix seconds.
const AFTER_THE_SCENE: u64 = 1_800_003_600;

/// The peer id of the nodes of these tests.
const NODE_ID: &str = "12D3KooWD3eckifWpRn9wQpMG9R9hX3sD158z7EqHWmweQAJU5SA";

/// The longest a test waits for what must come.
const PATIENCE: Duration = Duration::from_secs(60);

/// The two backends of the window.
struct Both {
    first_run: SdkFirstRunBackend,
    chat: SdkChatBackend,
}

/// The environment the profile of the scene was made in.
fn environment() -> ProfileEnvironment {
    ProfileEnvironment::for_open()
        .test_cost()
        .with_wall_clock(ManualClock::at_unix_secs(AFTER_THE_SCENE).wall_clock())
}

/// The two backends of the window on the profile folder `dir`.
fn both(dir: &Path) -> Both {
    let library = defaults_for_no_file().expect("the defaults are taken");
    let (chat, inbox) = chat::start(library, None).expect("the chat runtime starts");
    let first_run = SdkFirstRunBackend::start_all(
        dir.to_path_buf(),
        library,
        Outlets {
            chat: Some(inbox),
            pasted_seed: None,
        },
        environment,
        Reach::of_the_product(),
    )
    .expect("the account worker starts");
    Both { first_run, chat }
}

/// A runtime for the waits of a test.
fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("the test runtime starts")
}

/// Makes an account in `dir` whose devices changed as `serve` says while it was
/// open, so a change waits for an answer, and closes it.
fn make_account_with_a_change(dir: &Path, serve: fn(&OwnDeviceScene)) {
    let scene = OwnDeviceScene::create(dir);
    let changed = async {
        let handle = scene.open().await.expect("the handle opens");
        let mut wake = handle.own_device_notice_wake();
        // The first check of the own list finds the list that is served.
        serve(&scene);
        let network = public_network().expect("the public network id is valid");
        let networks = vec![NetworkNodes::new(network, vec![node_at(1)])];
        let started = handle.start_own_list_recheck(networks, RecheckSettings::default());
        assert!(started.await.is_ok());
        while handle
            .own_device_notices()
            .await
            .expect("the list is read")
            .is_empty()
        {
            assert_eq!(wake.next().await, Some(()), "no change came");
        }
        assert!(handle.close().await.is_ok());
    };
    runtime()
        .block_on(async { tokio::time::timeout(PATIENCE, changed).await })
        .expect("the change came in time");
}

/// The address of a node of this computer at `port`.
fn node_at(port: u16) -> String {
    format!("/ip4/127.0.0.1/tcp/{port}/p2p/{NODE_ID}")
}

/// A place of this computer that takes connections and says nothing, and the
/// address of a node there.
fn silent_node() -> (TcpListener, String) {
    let place = TcpListener::bind(("127.0.0.1", 0)).expect("a free port");
    let port = place.local_addr().expect("the address of the port").port();
    (place, node_at(port))
}

/// The connection that someone makes to `place`, which must come in time.
fn taken_by(place: &TcpListener) -> TcpStream {
    place.set_nonblocking(true).expect("the port can be asked");
    let begun = Instant::now();
    loop {
        match place.accept() {
            Ok((connection, _)) => return connection,
            Err(error) if error.kind() == ErrorKind::WouldBlock => {
                assert!(begun.elapsed() < PATIENCE, "the node was not dialled");
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(error) => panic!("the port cannot be asked: {error}"),
        }
    }
}

/// Asks `call` once. `true` when it has no answer yet.
fn waits<T>(call: &mut PortFuture<T>) -> bool {
    let mut context = Context::from_waker(Waker::noop());
    call.as_mut().poll(&mut context).is_pending()
}

/// What the unlock of the account of the scene says.
fn unlock(first_run: &SdkFirstRunBackend) -> UnlockAnswer {
    let password = SecretText::from_field(SCENE_PASSWORD.to_owned());
    block_on(first_run.unlock(password, UnlockPolicy::Checked)).expect("the account unlocks")
}

/// The changes the unlock of a removed device brings.
fn unlock_removed(first_run: &SdkFirstRunBackend) -> Vec<OwnChange> {
    match unlock(first_run) {
        UnlockAnswer::Removed { changes, .. } => changes.expect("the changes were read"),
        other => panic!("the device was removed: {other:?}"),
    }
}

/// The kinds of the parts of `changes`, one list for each change.
fn kinds_of(changes: &[OwnChange]) -> Vec<Vec<OwnChangeKind>> {
    changes
        .iter()
        .map(|change| change.parts().iter().map(|part| part.kind).collect())
        .collect()
}

#[test]
fn the_notices_are_read_before_the_node_step_and_before_any_dial() {
    let folder = private_tempdir().expect("a folder for the profile");
    make_account_with_a_change(folder.path(), OwnDeviceScene::serve_list_that_adds_a_device);
    // A node the unlock could dial.
    let (place, listed) = silent_node();
    let text = format!("node_addresses = [{listed:?}]\n").into_bytes();
    update_settings_file(folder.path(), |_current| Ok::<_, ()>(text.clone()))
        .expect("the settings file is written");
    let Both { first_run, chat } = both(folder.path());

    let UnlockAnswer::Opened(unlocked) = unlock(&first_run) else {
        panic!("the device belongs to its account")
    };
    // The answer that leads to the node step brings the changes with it, and
    // the account has no node of its own yet.
    assert_eq!(kinds_of(&unlocked.changes), [[OwnChangeKind::DeviceAdded]]);
    assert!(
        matches!(unlocked.node, AccountNode::None { .. }),
        "{:?}",
        unlocked.node
    );
    // They are read again, and answered, with no node either.
    let read = block_on(first_run.own_changes());
    assert_eq!(read.this_device, Ok(ThisDevice::InAccount));
    assert_eq!(read.changes, Ok(unlocked.changes.clone()));
    let change = unlocked.changes[0].id();
    let answered = block_on(first_run.answer_change(change, OwnAnswer::NotMine));
    assert_eq!(answered, Ok(()));
    assert_eq!(block_on(first_run.own_changes()).changes, Ok(Vec::new()));

    first_run.shut_down();
    drop(chat);
    place.set_nonblocking(true).expect("the port can be asked");
    let dialled = place.accept().map_err(|error| error.kind());
    assert_eq!(
        dialled.err(),
        Some(ErrorKind::WouldBlock),
        "a node was dialled"
    );
}

#[test]
fn a_node_that_never_answers_does_not_hide_a_pending_notice() {
    let folder = private_tempdir().expect("a folder for the profile");
    make_account_with_a_change(folder.path(), OwnDeviceScene::serve_list_that_adds_a_device);
    let (place, address) = silent_node();
    let Both { first_run, chat } = both(folder.path());
    let UnlockAnswer::Opened(unlocked) = unlock(&first_run) else {
        panic!("the device belongs to its account")
    };
    assert_eq!(unlocked.changes.len(), 1);
    let node = stored_node(&address).expect("the address is taken");
    assert_eq!(block_on(first_run.open_unlocked(&node)), Ok(()));

    let mut opening = chat.start();
    assert!(waits(&mut opening), "the silent node answered");
    // The start is a command of the person, and the notices count with the chat
    // runtime: an answer ends a quiet read of the inbox like any command.
    let running = first_run.notices.running.clone();
    runtime()
        .block_on(async { tokio::time::timeout(PATIENCE, running.one_runs()).await })
        .expect("the notices see the start");
    // The dial stands: the node took the connection and says nothing.
    let dialled = taken_by(&place);
    // The answer is asked for while the app waits for its node. The library
    // serves one call at a time, so it can come after the call to the node.
    let change = unlocked.changes[0].id();
    let mut answer = first_run.answer_change(change, OwnAnswer::Mine);
    let mut node_side = Some((place, dialled));
    let answered = block_on(std::future::poll_fn(|context| {
        let polled = answer.as_mut().poll(context);
        // Once it is asked for, the connection breaks, so the test does not
        // wait for the time limit.
        drop(node_side.take());
        polled
    }));
    assert_eq!(answered, Ok(()));
    assert_eq!(block_on(first_run.own_changes()).changes, Ok(Vec::new()));
}

#[test]
fn the_change_of_a_removal_waits_at_every_unlock_until_it_is_answered() {
    let folder = private_tempdir().expect("a folder for the profile");
    let serve = OwnDeviceScene::serve_list_that_removes_this_device;
    make_account_with_a_change(folder.path(), serve);
    let Both { first_run, chat } = both(folder.path());

    // Nobody answers before the lock.
    let first = unlock_removed(&first_run);
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].worst(), Some(OwnChangeKind::ThisDeviceRemoved));
    assert_eq!(block_on(first_run.open_to_read()), Ok(()));
    block_on(chat.lock());

    let again = unlock_removed(&first_run);
    assert_eq!(kinds_of(&again), kinds_of(&first));
    // The answer is taken also after the account went over to the app.
    assert_eq!(block_on(first_run.open_to_read()), Ok(()));
    let answer = first_run.answer_change(again[0].id(), OwnAnswer::NotMine);
    assert_eq!(block_on(answer), Ok(()));
    block_on(chat.lock());

    // Answered, it is gone, and the device is a removed one as before.
    assert_eq!(unlock_removed(&first_run), Vec::new());
}

/// The first-run backend on the profile folder `dir`, whose chat runtime ends
/// with the account it is given.
fn over_a_runtime_that_ends(dir: &Path, took: bool) -> SdkFirstRunBackend {
    let library = defaults_for_no_file().expect("the defaults are taken");
    SdkFirstRunBackend::start_all(
        dir.to_path_buf(),
        library,
        Outlets {
            chat: Some(ChatInbox::of_a_runtime_that_ends(took)),
            pasted_seed: None,
        },
        environment,
        Reach::of_the_product(),
    )
    .expect("the account worker starts")
}

/// Unlocks the account of the scene and hands it over on a node.
fn unlock_and_open(first_run: &SdkFirstRunBackend) -> Result<(), OpenAppFault> {
    let UnlockAnswer::Opened(_) = unlock(first_run) else {
        panic!("the device belongs to its account")
    };
    let node = stored_node(&node_at(1)).expect("the address is taken");
    block_on(first_run.open_unlocked(&node))
}

#[test]
fn an_account_lost_on_its_way_to_the_app_is_closed_and_unlocks_again() {
    let folder = private_tempdir().expect("a folder for the profile");
    make_account_with_a_change(folder.path(), OwnDeviceScene::serve_list_that_adds_a_device);
    let first_run = over_a_runtime_that_ends(folder.path(), false);
    let refused = Err(OpenAppFault::Unclassified);
    assert_eq!(unlock_and_open(&first_run), refused);
    // The notices hold nothing of it, so the lock of the profile is free.
    assert_eq!(block_on(first_run.own_changes()), OwnChanges::NOT_READ);
    let again = unlock(&first_run);
    assert!(matches!(again, UnlockAnswer::Opened(_)), "{again:?}");
}

#[test]
fn an_account_whose_app_ended_is_closed_when_the_gate_comes_back() {
    let folder = private_tempdir().expect("a folder for the profile");
    make_account_with_a_change(folder.path(), OwnDeviceScene::serve_list_that_adds_a_device);
    let first_run = over_a_runtime_that_ends(folder.path(), true);
    assert_eq!(unlock_and_open(&first_run), Ok(()));
    // The gate looks at the folder first, as after every lock.
    let start = block_on(first_run.profile_start());
    assert!(
        matches!(start, ProfileStart::ProfileExists { .. }),
        "{start:?}"
    );
    assert_eq!(block_on(first_run.own_changes()), OwnChanges::NOT_READ);
    let again = unlock(&first_run);
    assert!(matches!(again, UnlockAnswer::Opened(_)), "{again:?}");
}

#[test]
fn an_account_whose_app_ended_is_closed_when_the_window_closes() {
    let folder = private_tempdir().expect("a folder for the profile");
    make_account_with_a_change(folder.path(), OwnDeviceScene::serve_list_that_adds_a_device);
    let first_run = over_a_runtime_that_ends(folder.path(), true);
    assert_eq!(unlock_and_open(&first_run), Ok(()));
    // A wait of the window can hold the session longer than the backend lives.
    let waiting = first_run.notices.clone();
    first_run.shut_down();
    let next = over_a_runtime_that_ends(folder.path(), true);
    let again = unlock(&next);
    assert!(matches!(again, UnlockAnswer::Opened(_)), "{again:?}");
    drop(waiting);
}

#[test]
fn a_look_at_the_folder_closes_no_account_the_worker_holds() {
    let folder = private_tempdir().expect("a folder for the profile");
    make_account_with_a_change(folder.path(), OwnDeviceScene::serve_list_that_adds_a_device);
    let Both { first_run, chat } = both(folder.path());
    let UnlockAnswer::Opened(unlocked) = unlock(&first_run) else {
        panic!("the device belongs to its account")
    };
    let _ = block_on(first_run.profile_start());
    let read = block_on(first_run.own_changes());
    assert_eq!(read.changes, Ok(unlocked.changes));
    drop(first_run);
    drop(chat);
}

#[test]
fn a_pause_lasts_as_long_as_it_is_asked_for() {
    let folder = private_tempdir().expect("a folder for the profile");
    let first_run = over_a_runtime_that_ends(folder.path(), true);
    let begun = Instant::now();
    runtime().block_on(first_run.pause(ANSWER_WAIT));
    assert!(begun.elapsed() >= ANSWER_WAIT);
}
