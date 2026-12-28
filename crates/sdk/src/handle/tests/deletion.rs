// SPDX-License-Identifier: AGPL-3.0-only
//! The deletion of the open profile through the handle (ADR 0027 section 2.4; ADR 0028 section
//! 2.9): every refusal before the close leaves the account open, the right password ends the
//! session as a close does, and the lock is held up to the last removal. What each file does when
//! it cannot go is tested at its home, `profile/devices/own_exit/tests.rs`.

use std::{
    future::Future,
    io,
    path::{Path, PathBuf},
    pin::pin,
    sync::Arc,
    task::{Context, Poll},
    thread,
    time::Duration,
};

use pigeon_crypto::clock::{Timer, TimerSleep};
use pigeon_platform::{
    clock::SystemClock,
    keystore::Availability,
    profile_lock::{LockError, ProfileLock},
};
use pigeon_store::key_files::ProfileRemoved;
use pigeon_test_support::files;
use tokio::sync::watch;

use super::{
    closing::is_a_lost_node,
    fixture::{Home, PASSWORD, network, roles, runtime, start, until, within},
    link_scene::{Device, LinkScene},
    net::{Net, Script},
};
use crate::{
    OwnExitError, Profile, ProfileError,
    handle::{GatePassword, Handle, HandleError, HandleLimits, MAX_RECEIVE_WAIT},
    messenger::MIN_RECEIVE_POLL_INTERVAL,
    new_device_draft::ProfileEnvironment,
    profile::{
        CopyRoute, KeyStoreClass, QueueCopy, StoredProfile, UnlockRefusal,
        devices::own_observation::tests::{PASSWORD as SCENE_PASSWORD, Scene},
        test_environment::{CountingKeyStore, Script as StoreScript, with_key_store},
    },
    test_files::sibling,
};

fn password() -> GatePassword {
    GatePassword::new(std::str::from_utf8(PASSWORD).unwrap()).unwrap()
}

fn wrong_password() -> GatePassword {
    GatePassword::new("not the password").unwrap()
}

/// The names in the folder of `file`, sorted.
fn names_beside(file: &Path) -> Vec<String> {
    let mut names: Vec<String> = files::read_dir(file.parent().unwrap())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

fn is_deleted(database: &Path) -> bool {
    let lock = sibling(database, ".lock");
    names_beside(database) == [lock.file_name().unwrap().to_string_lossy()]
}

/// The refusal of the password gate.
fn gate(refused: Result<(), HandleError>) -> ProfileError {
    match refused {
        Err(HandleError::Gate(refused)) => refused,
        other => panic!("not a refusal of the gate: {other:?}"),
    }
}

/// A handle over a profile that is open already.
async fn handle_over(profile: Profile) -> (Handle, Arc<Script>) {
    let script = Script::new();
    let handle = Handle::spawn_on(
        runtime(),
        HandleLimits::default(),
        Arc::new(SystemClock),
        Net(Arc::clone(&script)),
        move || -> Result<Profile, ProfileError> { Ok(profile) },
    )
    .await
    .unwrap();
    (handle, script)
}

/// Asks for the lock of `database` until it gets it: the names that were in the folder then. The
/// database can go while its path is resolved: that request finds nothing, holds no lock and is
/// made again.
fn first_to_lock(database: PathBuf) -> thread::JoinHandle<Vec<String>> {
    thread::spawn(move || {
        loop {
            match ProfileLock::acquire(&database) {
                Ok(_held) => return names_beside(&database),
                Err(LockError::AlreadyHeld) => thread::yield_now(),
                Err(LockError::Io(error)) if error.kind() == io::ErrorKind::NotFound => {}
                Err(other) => panic!("the lock cannot be asked for: {other:?}"),
            }
        }
    })
}

#[tokio::test]
async fn a_removed_device_deletes_its_profile_through_the_handle() {
    Box::pin(within(async {
        let scene = LinkScene::of(Device::Removed, Duration::ZERO).await;

        scene
            .handle
            .delete_this_device_profile(LinkScene::password())
            .await
            .unwrap();

        assert!(is_deleted(&scene.database()));
    }))
    .await;
}

#[tokio::test]
async fn a_wrong_password_deletes_nothing_and_the_handle_goes_on() {
    within(async {
        let home = Home::new();
        let handle = start(&home, &Script::new()).await;
        let before = names_beside(&home.path());

        let refused = handle.delete_this_device_profile(wrong_password()).await;

        assert_eq!(
            gate(refused).unlock_refusal(),
            Some(UnlockRefusal::WrongPasswordOrFactor)
        );
        assert_eq!(names_beside(&home.path()), before);
        assert!(handle.rotation_status().await.is_ok(), "the handle goes on");
        handle
            .delete_this_device_profile(password())
            .await
            .expect("and takes the right password");
        assert!(is_deleted(&home.path()));
    })
    .await;
}

/// The owner thread asks the store of the unit tests, which refuses every call, for the item that
/// the store of this thread holds.
#[tokio::test]
async fn a_key_store_that_does_not_answer_deletes_nothing_and_the_handle_goes_on() {
    within(async {
        let home = Home::new();
        let store = CountingKeyStore::new(StoreScript::answering(Availability::Present));
        let profile = with_key_store(&store, || (home.opener())()).unwrap();
        let (handle, _script) = handle_over(profile).await;
        let before = names_beside(&home.path());

        let refused = handle.delete_this_device_profile(password()).await;

        assert_eq!(
            gate(refused).key_store_class(),
            Some(KeyStoreClass::Temporary)
        );
        assert_eq!(names_beside(&home.path()), before);
        assert!(handle.rotation_status().await.is_ok());
    })
    .await;
}

#[tokio::test]
async fn a_lost_device_key_deletes_nothing_and_the_handle_goes_on() {
    within(async {
        let home = Home::new();
        let store = CountingKeyStore::new(StoreScript::answering(Availability::Present));
        let profile = with_key_store(&store, || (home.opener())()).unwrap();
        files::remove_file(sibling(&home.path(), ".locator-10")).unwrap();
        let (handle, _script) = handle_over(profile).await;
        let before = names_beside(&home.path());

        let refused = handle.delete_this_device_profile(password()).await;

        assert_eq!(gate(refused).unlock_refusal(), Some(UnlockRefusal::KeyLost));
        assert_eq!(names_beside(&home.path()), before);
        assert!(handle.rotation_status().await.is_ok());
    })
    .await;
}

/// A directory at a name that the removal takes as a file: the file system refuses it. SQLite never
/// reads that name for this database, so the password gate does not meet it.
#[tokio::test]
async fn a_refusal_after_the_close_is_another_variant_and_remove_in_finishes_the_deletion() {
    within(async {
        let home = Home::new();
        let handle = start(&home, &Script::new()).await;
        let stays = sibling(&home.path(), "-shm");
        files::create_dir(&stays).unwrap();

        let ended = handle.delete_this_device_profile(password()).await;

        assert!(
            matches!(
                ended,
                Err(HandleError::Deletion(OwnExitError::FilesNotRemoved(_)))
            ),
            "{ended:?}"
        );
        assert!(matches!(
            handle.rotation_status().await,
            Err(HandleError::Closed)
        ));
        let environment = ProfileEnvironment::for_open();
        assert_eq!(
            Profile::stored_in(&home.path(), &environment).unwrap(),
            StoredProfile::KeyFileWithoutDatabase
        );
        files::remove_dir(&stays).unwrap();
        assert_eq!(
            Profile::remove_in(&home.path(), &environment).unwrap(),
            ProfileRemoved::Complete
        );
        assert!(is_deleted(&home.path()));
    })
    .await;
}

/// Another opener asks for the lock all the time: it gets it only when nothing of the profile is
/// left.
#[tokio::test]
async fn the_lock_is_held_from_the_password_to_the_last_removal() {
    within(async {
        let home = Home::new();
        let handle = start(&home, &Script::new()).await;
        let other = first_to_lock(home.path());

        handle.delete_this_device_profile(password()).await.unwrap();

        assert_eq!(other.join().unwrap(), ["profile.db.lock"]);
    })
    .await;
}

/// The control of the test above: after a close the lock is free, and the other opener finds the
/// whole profile.
#[tokio::test]
async fn a_close_before_the_removal_leaves_the_lock_to_another_opener() {
    within(async {
        let home = Home::new();
        let handle = start(&home, &Script::new()).await;
        let other = first_to_lock(home.path());

        handle.close().await.unwrap();

        let found = other.join().unwrap();
        assert!(
            found.contains(&"profile.db.rootkey".to_owned()),
            "{found:?}"
        );
        assert_eq!(
            Profile::remove_in(&home.path(), &ProfileEnvironment::for_open()).unwrap(),
            ProfileRemoved::Complete
        );
    })
    .await;
}

#[tokio::test]
async fn the_answer_comes_after_the_owner_thread_ended() {
    within(async {
        let home = Home::new();
        let handle = start(&home, &Script::new()).await;

        handle.delete_this_device_profile(password()).await.unwrap();

        let ended = pin!(handle.shared.wait_ended());
        assert!(matches!(
            ended.poll(&mut Context::from_waker(std::task::Waker::noop())),
            Poll::Ready(Ok(()))
        ));
    })
    .await;
}

#[tokio::test]
async fn a_receive_in_progress_is_dropped_by_the_right_password() {
    within(async {
        let (home, script) = (Home::new(), Script::new());
        let handle = start(&home, &script).await;
        let receiver = handle
            .publish_inbox(&network(b"public"), &roles())
            .await
            .unwrap();
        script.hold_fetches();
        let receive = handle.receive(receiver, MAX_RECEIVE_WAIT, MIN_RECEIVE_POLL_INTERVAL);
        until(|| Script::count(&script.fetches) == 1).await;

        handle.delete_this_device_profile(password()).await.unwrap();

        assert!(matches!(receive.await, Err(HandleError::Closed)));
        assert!(is_deleted(&home.path()));
    })
    .await;
}

#[tokio::test]
async fn a_wrong_password_cuts_no_read_in_progress() {
    within(async {
        let (home, script) = (Home::new(), Script::new());
        let handle = start(&home, &script).await;
        let receiver = handle
            .publish_inbox(&network(b"public"), &roles())
            .await
            .unwrap();
        script.hold_fetches();
        let read = handle.poll(receiver);
        until(|| Script::count(&script.fetches) == 1).await;

        let refused = handle.delete_this_device_profile(wrong_password()).await;

        assert_eq!(
            gate(refused).unlock_refusal(),
            Some(UnlockRefusal::WrongPasswordOrFactor)
        );
        script.fetch_gate.open();
        assert!(read.await.is_ok(), "the read came to its end");
    })
    .await;
}

#[tokio::test]
async fn a_send_in_progress_completes_and_every_queued_command_and_clone_answers_closed() {
    within(async {
        let (home, script) = (Home::new(), Script::new());
        let handle = start(&home, &script).await;
        let clone = handle.clone();
        script.hold_connects();
        let running = handle.publish_inbox(&network(b"public"), &roles());
        until(|| Script::count(&script.own_connects) == 1).await;
        let queued = handle.publish_inbox(&network(b"private"), &roles());

        let deletion = handle.delete_this_device_profile(password());
        script.connect_gate.open();
        deletion.await.unwrap();

        assert!(running.await.is_ok(), "a started send completes");
        assert!(matches!(queued.await, Err(HandleError::Closed)));
        assert_eq!(
            Script::count(&script.own_connects),
            1,
            "the queued publish never ran"
        );
        assert!(matches!(
            clone.rotation_status().await,
            Err(HandleError::Closed)
        ));
        assert!(matches!(
            clone.delete_this_device_profile(password()).await,
            Err(HandleError::Closed)
        ));
    })
    .await;
}

#[tokio::test]
async fn the_outbox_goes_with_the_profile_and_nothing_of_it_is_sent() {
    within(async {
        let scene = Scene::new();
        scene.baseline();
        let device = scene
            .profile
            .published_records_crypto(&scene.account_id())
            .unwrap()
            .unwrap()
            .device_list_crypto()
            .active_device(scene.own_id())
            .unwrap();
        let copy = QueueCopy::fresh(CopyRoute::Mailbox {
            network: b"public".to_vec(),
        });
        let now = scene.profile.outbox_now().unwrap();
        scene
            .profile
            .queue_copy_for_tests(&device, &copy, &[7; 100], now)
            .unwrap();
        let Scene {
            profile,
            path,
            directory: _folder,
            ..
        } = scene;
        let (handle, script) = handle_over(profile).await;

        handle
            .delete_this_device_profile(GatePassword::new(SCENE_PASSWORD).unwrap())
            .await
            .unwrap();

        assert!(is_deleted(&path));
        assert_eq!(Script::count(&script.outbound_connects), 0);
        assert_eq!(Script::count(&script.own_connects), 0);
    })
    .await;
}

/// A timer whose pauses last until the test lets them go.
struct HeldPauses {
    started: watch::Sender<usize>,
    released: watch::Sender<bool>,
}

impl HeldPauses {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            started: watch::channel(0).0,
            released: watch::channel(false).0,
        })
    }
}

impl Timer for HeldPauses {
    fn sleep(&self, _duration: Duration) -> TimerSleep {
        self.started.send_modify(|started| *started += 1);
        let mut released = self.released.subscribe();
        Box::pin(async move {
            let _ = released.wait_for(|released| *released).await;
        })
    }
}

/// The node refuses the first put as full, so the send waits before it tries again: that wait is
/// held, and the send is in progress until the test lets it go.
#[tokio::test]
async fn a_deletion_during_a_linking_send_is_refused_and_changes_nothing() {
    Box::pin(within(async {
        let pauses = HeldPauses::new();
        let scene = LinkScene::pausing_on(Arc::clone(&pauses) as Arc<dyn Timer>).await;
        let before = names_beside(&scene.database());
        let offer = scene.confirmed_offer().await;
        scene.node.refuse_puts(1);
        let send = scene.handle.link_send(offer, LinkScene::password());
        until(|| *pauses.started.borrow() == 1).await;

        for typed in [LinkScene::password(), LinkScene::wrong_password()] {
            let refused = scene.handle.delete_this_device_profile(typed).await;
            assert!(
                matches!(refused, Err(HandleError::LinkingSendRunning)),
                "{refused:?}"
            );
        }

        assert_eq!(names_beside(&scene.database()), before);
        pauses.released.send_replace(true);
        send.await.expect("the send went on");
        assert_eq!(scene.node.put_blobs().len(), 1);
    }))
    .await;
}

#[tokio::test]
async fn a_deletion_whose_caller_left_before_the_password_was_checked_deletes_nothing() {
    within(async {
        let (home, script) = (Home::new(), Script::new());
        let handle = start(&home, &script).await;
        script.hold_connects();
        let running = handle.publish_inbox(&network(b"public"), &roles());
        until(|| Script::count(&script.own_connects) == 1).await;
        let before = names_beside(&home.path());

        drop(handle.delete_this_device_profile(password()));
        script.connect_gate.open();
        running.await.unwrap();

        assert!(handle.rotation_status().await.is_ok(), "the handle goes on");
        assert_eq!(names_beside(&home.path()), before);
    })
    .await;
}

#[tokio::test]
async fn a_deletion_that_a_close_overtakes_is_closed_and_deletes_nothing() {
    within(async {
        let (home, script) = (Home::new(), Script::new());
        let handle = start(&home, &script).await;
        script.hold_connects();
        let running = handle.publish_inbox(&network(b"public"), &roles());
        until(|| Script::count(&script.own_connects) == 1).await;

        let deletion = handle.delete_this_device_profile(password());
        handle.close().await.unwrap();
        script.connect_gate.open();

        assert!(is_a_lost_node(&running.await));
        assert!(matches!(deletion.await, Err(HandleError::Closed)));
        drop(home.open_here().expect("the profile is there"));
    })
    .await;
}

#[tokio::test]
async fn a_second_deletion_while_one_waits_is_busy() {
    within(async {
        let (home, script) = (Home::new(), Script::new());
        let handle = start(&home, &script).await;
        script.hold_connects();
        let running = handle.publish_inbox(&network(b"public"), &roles());
        until(|| Script::count(&script.own_connects) == 1).await;

        let first = handle.delete_this_device_profile(password());
        let second = handle.clone().delete_this_device_profile(password()).await;
        script.connect_gate.open();

        assert!(matches!(second, Err(HandleError::Busy)), "{second:?}");
        first.await.unwrap();
        assert!(running.await.is_ok());
        assert!(is_deleted(&home.path()));
    })
    .await;
}

/// The request waits behind the command that panics, so it is never answered.
#[tokio::test]
async fn a_deletion_whose_owner_thread_panics_is_actor_panicked_and_not_closed() {
    within(async {
        let (home, script) = (Home::new(), Script::new());
        let handle = start(&home, &script).await;
        script.hold_connects();
        let panics = handle.publish_inbox(&network(b"public"), &roles());
        until(|| Script::count(&script.own_connects) == 1).await;
        let deletion = handle.delete_this_device_profile(password());

        script.panic_on_connect();
        script.connect_gate.open();

        assert!(matches!(deletion.await, Err(HandleError::ActorPanicked)));
        assert!(matches!(panics.await, Err(HandleError::Closed)));
        drop(home.open_here().expect("the profile is there"));
    })
    .await;
}
