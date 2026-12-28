// SPDX-License-Identifier: AGPL-3.0-only
//! How the owner thread starts, ends and fails: ADR 0028 section 2.9, "Thread" and
//! "Shutdown and drop order".

use std::{
    sync::{Arc, Mutex, mpsc},
    thread,
    time::Duration,
};

use pigeon_crypto::clock::{Timer as _, timeout};
use pigeon_platform::{clock::SystemClock, timer::TokioTimer};

use super::{
    closing::is_a_lost_node,
    fixture::{Home, network, roles, runtime, start, until, within},
    net::{Net, Script},
};
use crate::{
    Profile, ProfileError,
    error::SdkError,
    handle::{Handle, HandleError, HandleLimits, OWNER_STACK_BYTES, STARTED_STACK_BYTES},
    messenger::MIN_RECEIVE_POLL_INTERVAL,
    new_device_draft::ProfileEnvironment,
    profile::test_mailboxes::damage_the_stored_seed,
};

/// The longest wait a receive may ask for, which is longer than any of these tests lasts.
const LONG_WAIT: Duration = crate::handle::MAX_RECEIVE_WAIT;

#[test]
fn the_product_stack_is_three_mebibytes_and_these_tests_start_the_owner_thread_on_half_of_it() {
    assert_eq!(OWNER_STACK_BYTES, 3_145_728);
    assert_eq!(STARTED_STACK_BYTES * 2, OWNER_STACK_BYTES);
}

#[tokio::test]
async fn the_profile_opens_and_every_connect_runs_on_the_owner_thread_and_the_connector_drops_there()
 {
    within(async {
        let (home, script) = (Home::new(), Script::new());
        let opened_on = Arc::new(Mutex::new(None));
        let recorded = Arc::clone(&opened_on);
        let open = home.opener();
        let handle = Handle::spawn_on(
            runtime(),
            HandleLimits::default(),
            Arc::new(SystemClock),
            Net(Arc::clone(&script)),
            move || {
                let current = thread::current();
                *recorded.lock().unwrap() = Some((current.id(), current.name().map(str::to_owned)));
                open()
            },
        )
        .await
        .unwrap();

        handle
            .publish_inbox(&network(b"public"), &roles())
            .await
            .unwrap();
        handle.close().await.unwrap();

        let (owner, name) = opened_on.lock().unwrap().clone().unwrap();
        assert_ne!(
            owner,
            thread::current().id(),
            "not the thread of the caller"
        );
        assert_eq!(name.as_deref(), Some("pigeon-sdk-owner"));
        let connects = script.threads.lock().unwrap().clone();
        assert!(!connects.is_empty(), "the publish made connections");
        assert!(connects.iter().all(|thread| *thread == owner));
        assert_eq!(*script.dropped_on.lock().unwrap(), vec![owner]);
    })
    .await;
}

#[tokio::test]
async fn close_waits_for_the_end_and_the_file_lock_is_free_when_it_returns() {
    within(async {
        let (home, script) = (Home::new(), Script::new());
        let handle = start(&home, &script).await;
        assert!(
            matches!(home.open_here(), Err(ProfileError::AlreadyOpen)),
            "the owner thread holds the lock while it runs"
        );

        handle.close().await.unwrap();

        drop(home.open_here().expect("the lock is released at once"));
    })
    .await;
}

#[tokio::test]
async fn close_from_two_clones_and_again_after_the_end_all_complete() {
    within(async {
        let (home, script) = (Home::new(), Script::new());
        let handle = start(&home, &script).await;
        let clone = handle.clone();

        let (first, second) = tokio::join!(handle.close(), clone.close());
        assert!(first.is_ok() && second.is_ok());

        assert!(handle.close().await.is_ok(), "later calls complete at once");
        assert!(matches!(
            handle.rotation_status().await,
            Err(HandleError::Closed)
        ));
    })
    .await;
}

#[tokio::test]
async fn dropping_the_last_clone_without_close_releases_the_lock() {
    within(async {
        let (home, script) = (Home::new(), Script::new());
        let handle = start(&home, &script).await;
        let clone = handle.clone();

        drop(handle);
        assert!(
            clone.rotation_status().await.is_ok(),
            "one clone keeps the thread"
        );
        drop(clone);

        drop(home.reopened().await);
    })
    .await;
}

#[tokio::test]
async fn a_bare_drop_during_a_send_in_progress_holds_the_lock_until_it_ends() {
    within(async {
        let (home, script) = (Home::new(), Script::new());
        let handle = start(&home, &script).await;
        let (release, held) = mpsc::channel::<()>();
        script.at_the_next_dial(move || {
            let _ = held.recv();
        });
        let publish = handle.publish_inbox(&network(b"public"), &roles());
        until(|| Script::count(&script.own_connects) == 1).await;

        drop(publish);
        drop(handle);

        assert!(
            matches!(home.open_here(), Err(ProfileError::AlreadyOpen)),
            "a reopen in the window fails closed on the held lock, never a second writer"
        );
        release.send(()).unwrap();
        drop(home.reopened().await);
    })
    .await;
}

#[tokio::test]
async fn close_during_a_long_receive_returns_promptly() {
    within(async {
        let (home, script) = (Home::new(), Script::new());
        let handle = start(&home, &script).await;
        let receiver = handle
            .publish_inbox(&network(b"public"), &roles())
            .await
            .unwrap();
        script.hold_fetches();
        let receive = handle.receive(receiver, LONG_WAIT, MIN_RECEIVE_POLL_INTERVAL);
        until(|| Script::count(&script.fetches) == 1).await;

        within(handle.close()).await.unwrap();

        assert!(matches!(receive.await, Err(HandleError::Closed)));
        drop(home.open_here().expect("the lock is free"));
    })
    .await;
}

/// The longest wait is a value of the handle, not of the constant alone: 60 s is queued and runs,
/// and a nanosecond more is refused at the call, so the node is not asked and nothing is queued.
#[tokio::test]
async fn a_receive_of_exactly_the_limit_is_queued_and_a_nanosecond_more_is_refused_at_the_call() {
    within(async {
        let (home, script) = (Home::new(), Script::new());
        let handle = start(&home, &script).await;
        let receiver = handle
            .publish_inbox(&network(b"public"), &roles())
            .await
            .unwrap();
        script.hold_fetches();

        let too_long = handle
            .receive(
                receiver,
                LONG_WAIT + Duration::from_nanos(1),
                MIN_RECEIVE_POLL_INTERVAL,
            )
            .await;
        let queued = handle.receive(receiver, LONG_WAIT, MIN_RECEIVE_POLL_INTERVAL);
        until(|| Script::count(&script.fetches) == 1).await;
        drop(queued);

        assert!(matches!(too_long, Err(HandleError::ReceiveWaitTooLong)));
        assert_eq!(
            Script::count(&script.fetches),
            1,
            "only the receive of the limit asked the node"
        );
    })
    .await;
}

#[tokio::test]
async fn dropping_the_last_clone_during_a_receive_tears_the_owner_down() {
    within(async {
        let (home, script) = (Home::new(), Script::new());
        let handle = start(&home, &script).await;
        let receiver = handle
            .publish_inbox(&network(b"public"), &roles())
            .await
            .unwrap();
        script.hold_fetches();
        let receive = handle.receive(receiver, LONG_WAIT, MIN_RECEIVE_POLL_INTERVAL);
        until(|| Script::count(&script.fetches) == 1).await;

        drop(handle);

        assert!(matches!(receive.await, Err(HandleError::Closed)));
        drop(home.reopened().await);
    })
    .await;
}

#[tokio::test]
async fn a_queued_command_gets_closed_at_shutdown_and_never_runs() {
    within(async {
        let (home, script) = (Home::new(), Script::new());
        let handle = start(&home, &script).await;
        script.hold_connects();
        let first = handle.publish_inbox(&network(b"public"), &roles());
        until(|| Script::count(&script.own_connects) == 1).await;
        let (card, second, status) = (
            handle.contact_card(&crate::NetworkId::public(), &roles()),
            handle.publish_inbox(&network(b"private"), &roles()),
            handle.rotation_status(),
        );

        handle.close().await.unwrap();
        script.connect_gate.open();

        let started = first.await;
        assert!(
            is_a_lost_node(&started),
            "the started publish ends as at a node that is gone: {:?}",
            started.err()
        );
        assert!(matches!(card.await, Err(HandleError::Closed)));
        assert!(matches!(second.await, Err(HandleError::Closed)));
        assert!(matches!(status.await, Err(HandleError::Closed)));
        assert_eq!(
            Script::count(&script.own_connects),
            1,
            "the queued publish never ran"
        );
        assert_eq!(
            Script::count(&script.outbound_connects),
            0,
            "nor did the queued card, and the started publish asked no other node"
        );
    })
    .await;
}

#[tokio::test]
async fn a_connector_panic_gives_closed_then_actor_panicked_and_frees_the_lock() {
    within(async {
        let (home, script) = (Home::new(), Script::new());
        let handle = start(&home, &script).await;
        script.panic_on_connect();

        let published = handle.publish_inbox(&network(b"public"), &roles()).await;

        assert!(matches!(published, Err(HandleError::Closed)));
        assert!(matches!(
            handle.close().await,
            Err(HandleError::ActorPanicked)
        ));
        assert!(
            matches!(handle.close().await, Err(HandleError::ActorPanicked)),
            "every later close says the same"
        );
        drop(home.open_here().expect("unwinding released the lock"));
    })
    .await;
}

#[tokio::test]
async fn an_open_that_panics_is_actor_panicked_and_the_lock_is_free_when_the_error_arrives() {
    within(async {
        let (home, script) = (Home::new(), Script::new());
        let open = home.opener();

        let refused = Handle::spawn_on(
            runtime(),
            HandleLimits::default(),
            Arc::new(SystemClock),
            Net(Arc::clone(&script)),
            move || -> Result<Profile, ProfileError> {
                drop(open().unwrap());
                panic!("the open panics on purpose");
            },
        )
        .await;

        assert!(matches!(refused.err(), Some(HandleError::ActorPanicked)));
        drop(
            home.open_here()
                .expect("the thread ended before the error arrived: no lock is held"),
        );
    })
    .await;
}

#[tokio::test]
async fn a_spawn_that_is_dropped_before_the_open_ends_leaves_no_thread_and_no_lock() {
    within(async {
        let (home, script) = (Home::new(), Script::new());
        let (release, released) = std::sync::mpsc::channel::<()>();
        let (opened, was_opened) = std::sync::mpsc::channel::<()>();
        let open = home.opener();
        let spawning = Handle::spawn_on(
            runtime(),
            HandleLimits::default(),
            Arc::new(SystemClock),
            Net(Arc::clone(&script)),
            move || {
                released.recv().unwrap();
                let profile = open();
                opened.send(()).unwrap();
                profile
            },
        );

        assert!(
            timeout(&TokioTimer, Duration::from_millis(50), spawning)
                .await
                .is_err(),
            "the open is still waiting"
        );
        release.send(()).unwrap();
        // A try to open the file while the thread creates it would take the lock from the thread,
        // so nothing touches the file before the open ended.
        while was_opened.try_recv().is_err() {
            TokioTimer.sleep(Duration::from_millis(5)).await;
        }

        drop(home.reopened().await);
    })
    .await;
}

#[tokio::test]
async fn a_wrong_password_is_open_failed_and_leaves_no_thread_and_no_lock() {
    within(async {
        let (home, script) = (Home::new(), Script::new());
        drop((home.opener())().unwrap());
        let path = home.path();

        let refused = Handle::spawn_on(
            runtime(),
            HandleLimits::default(),
            Arc::new(SystemClock),
            Net(Arc::clone(&script)),
            move || {
                Profile::open_existing_in(
                    &path,
                    b"not the password",
                    &ProfileEnvironment::for_open(),
                )
            },
        )
        .await;

        assert!(matches!(
            refused.err(),
            Some(HandleError::OpenFailed(ProfileError::Protection(_)))
        ));
        assert_eq!(
            script.dropped_on.lock().unwrap().len(),
            1,
            "the connector was dropped before the error arrived"
        );
        drop(
            home.open_here()
                .expect("the failed open holds no lock, the right password opens"),
        );
    })
    .await;
}

/// The owner thread opens the profile and then builds the messenger over it: when the second
/// step fails, the spawn answers with that error only after the connector and the profile are
/// gone, so the file lock is free when the error arrives.
#[tokio::test]
async fn a_spawn_whose_messenger_cannot_be_built_answers_after_the_connector_and_the_lock_are_gone()
{
    within(async {
        let (home, script) = (Home::new(), Script::new());
        let open = home.opener();

        let spawned = Handle::spawn_on(
            runtime(),
            HandleLimits::default(),
            Arc::new(SystemClock),
            Net(Arc::clone(&script)),
            move || {
                let profile = open()?;
                damage_the_stored_seed(&profile);
                Ok(profile)
            },
        )
        .await;

        assert!(matches!(
            spawned.err(),
            Some(HandleError::Sdk(SdkError::SeedUnreadable))
        ));
        assert_eq!(
            script.dropped_on.lock().unwrap().len(),
            1,
            "the connector was dropped before the error arrived"
        );
        // The seed is damaged, so the file does not open for another reason; it must not be held.
        assert!(
            !matches!(home.open_here().err(), Some(ProfileError::AlreadyOpen)),
            "the file lock is free when the error arrives"
        );
    })
    .await;
}
