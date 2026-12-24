// SPDX-License-Identifier: AGPL-3.0-only
//! The change of the password of the open profile through the handle (ADR 0008 section 2.10): what
//! opens afterwards, what each refusal leaves, and its turn in the queue. What the file system
//! fails at is tested at its home, `profile/tests/password_change_answers.rs`.

use std::{
    num::NonZeroUsize,
    sync::{Arc, mpsc},
};

use pigeon_platform::{clock::SystemClock, keystore::Availability};

use super::{
    closing::is_a_lost_node,
    fixture::{Home, PASSWORD, network, roles, runtime, start, until, within},
    link_scene::{LinkScene, is_gate_refusal},
    net::{Net, Script},
};
use crate::{
    Profile, ProfileError,
    handle::{GatePassword, Handle, HandleError, HandleLimits, NewPassword},
    messenger::MIN_RECEIVE_POLL_INTERVAL,
    new_device_draft::ProfileEnvironment,
    profile::{
        KeyStoreClass, PasswordChanged, PasswordRefusalKind, UnlockRefusal,
        password_change::gap,
        test_environment::{CountingKeyStore, Script as StoreScript, with_key_store},
    },
    test_files::sibling,
};

const NEW: &str = "a new handle password";
const OTHER_NEW: &str = "another new handle password";

fn current() -> GatePassword {
    GatePassword::new(std::str::from_utf8(PASSWORD).unwrap()).unwrap()
}

fn new(typed: &str) -> NewPassword {
    NewPassword::new(typed).unwrap()
}

fn key_file(home: &Home) -> Vec<u8> {
    std::fs::read(sibling(&home.path(), ".rootkey")).unwrap()
}

fn opens_with(home: &Home, password: &[u8]) -> bool {
    match Profile::open_existing_in(&home.path(), password, &ProfileEnvironment::for_open()) {
        Ok(_) => true,
        Err(refused) => {
            assert_eq!(
                refused.unlock_refusal(),
                Some(UnlockRefusal::WrongPasswordOrFactor)
            );
            false
        }
    }
}

/// The error of the profile in the one variant that says that nothing was changed.
fn unchanged(error: HandleError) -> ProfileError {
    match error {
        HandleError::PasswordUnchanged(refused) => refused,
        other => panic!("not the refusal of a change: {other:?}"),
    }
}

/// A handle over `home` whose owner thread runs `prepare` before it opens the profile.
async fn start_after(
    home: &Home,
    script: &Arc<Script>,
    prepare: impl FnOnce() + Send + 'static,
) -> Handle {
    let open = home.opener();
    Handle::spawn_on(
        runtime(),
        HandleLimits::default(),
        Arc::new(SystemClock),
        Net(Arc::clone(script)),
        move || {
            prepare();
            open()
        },
    )
    .await
    .unwrap()
}

#[tokio::test]
async fn the_password_is_changed_through_the_handle() {
    within(async {
        let home = Home::new();
        let handle = start(&home, &Script::new()).await;
        let before = key_file(&home);

        let changed = handle.change_password(current(), new(NEW)).await.unwrap();

        assert_eq!(changed, PasswordChanged::Changed);
        assert_ne!(key_file(&home), before);
        assert!(
            matches!(home.open_here().err(), Some(ProfileError::AlreadyOpen)),
            "the profile stays open and locked"
        );
        handle.close().await.unwrap();
        assert!(opens_with(&home, NEW.as_bytes()));
    })
    .await;
}

#[tokio::test]
async fn the_old_password_opens_nothing_after_the_change() {
    within(async {
        let home = Home::new();
        let handle = start(&home, &Script::new()).await;

        let _ = handle.change_password(current(), new(NEW)).await.unwrap();
        handle.close().await.unwrap();

        assert!(!opens_with(&home, PASSWORD));
    })
    .await;
}

#[tokio::test]
async fn a_linking_send_after_the_change_asks_for_the_new_password() {
    Box::pin(within(async {
        let mut scene = LinkScene::ready().await;
        let _ = scene
            .handle
            .change_password(LinkScene::password(), new(NEW))
            .await
            .unwrap();
        let offer = scene.confirmed_offer().await;

        let old = scene
            .handle
            .link_send(offer, LinkScene::password())
            .await
            .unwrap_err();

        assert!(is_gate_refusal(&old), "{old:?}");
        assert_eq!(scene.node.put_blobs(), Vec::<Vec<u8>>::new());
        let next = scene.offer_another().await;
        scene
            .handle
            .link_confirm(
                next.offer(),
                crate::handle::LinkConfirmation::DisplayedMatch,
            )
            .await
            .unwrap();
        scene
            .handle
            .link_send(next.offer(), GatePassword::new(NEW).unwrap())
            .await
            .expect("the new password opens the gate");
    }))
    .await;
}

#[tokio::test]
async fn a_wrong_current_password_changes_nothing_and_the_handle_goes_on() {
    within(async {
        let home = Home::new();
        let handle = start(&home, &Script::new()).await;
        let before = key_file(&home);

        let refused = handle
            .change_password(GatePassword::new("not the password").unwrap(), new(NEW))
            .await
            .unwrap_err();

        assert_eq!(
            unchanged(refused).unlock_refusal(),
            Some(UnlockRefusal::WrongPasswordOrFactor)
        );
        assert_eq!(key_file(&home), before);
        assert_eq!(
            handle.change_password(current(), new(NEW)).await.unwrap(),
            PasswordChanged::Changed,
            "the handle goes on, and the old password is still the one"
        );
    })
    .await;
}

#[test]
fn a_new_password_that_breaks_a_rule_is_refused_when_it_is_made_with_the_place_of_the_character() {
    let short = unchanged(NewPassword::new("short").err().unwrap());
    let odd = unchanged(NewPassword::new("a new \u{E000} passphrase").err().unwrap());

    assert_eq!(
        short.password_refusal_kind(),
        Some(PasswordRefusalKind::TooShort)
    );
    assert_eq!(
        odd.password_refusal_kind(),
        Some(PasswordRefusalKind::CharacterNotAllowed)
    );
    assert_eq!(odd.refused_character_position(), NonZeroUsize::new(7));
}

#[test]
fn a_new_password_is_kept_as_typed_in_a_buffer_of_its_exact_size() {
    let typed = "a new password \u{e9}";

    let password = new(typed);

    assert_eq!(password.as_bytes(), typed.as_bytes());
    assert_eq!(password.capacity(), typed.len());
}

/// The owner thread asks the store of the unit tests, which refuses every call, for the item that
/// the store of this thread holds.
#[tokio::test]
async fn a_key_store_that_does_not_answer_changes_nothing_and_the_handle_goes_on() {
    within(async {
        let (home, script) = (Home::new(), Script::new());
        let store = CountingKeyStore::new(StoreScript::answering(Availability::Present));
        let profile = with_key_store(&store, || (home.opener())()).unwrap();
        let handle = Handle::spawn_on(
            runtime(),
            HandleLimits::default(),
            Arc::new(SystemClock),
            Net(script),
            move || -> Result<Profile, ProfileError> { Ok(profile) },
        )
        .await
        .unwrap();
        let before = key_file(&home);

        let refused = handle
            .change_password(current(), new(NEW))
            .await
            .unwrap_err();

        assert_eq!(
            unchanged(refused).key_store_class(),
            Some(KeyStoreClass::Temporary)
        );
        assert_eq!(key_file(&home), before);
        assert!(handle.rotation_status().await.is_ok());
    })
    .await;
}

#[tokio::test]
async fn a_change_waits_its_turn_behind_a_running_read_and_does_not_cut_it() {
    within(async {
        let (home, script) = (Home::new(), Script::new());
        let handle = start(&home, &script).await;
        let receiver = handle
            .publish_inbox(&network(b"public"), &roles())
            .await
            .unwrap();
        let before = key_file(&home);
        script.hold_fetches();
        let read = handle.poll(receiver);
        until(|| Script::count(&script.fetches) == 1).await;

        let change = handle.change_password(current(), new(NEW));

        assert_eq!(key_file(&home), before, "it waits");
        script.fetch_gate.open();
        assert!(read.await.is_ok(), "the read came to its end");
        assert_eq!(change.await.unwrap(), PasswordChanged::Changed);
    })
    .await;
}

#[tokio::test]
async fn a_change_whose_caller_left_before_its_turn_changes_nothing() {
    within(async {
        let (home, script) = (Home::new(), Script::new());
        let handle = start(&home, &script).await;
        let receiver = handle
            .publish_inbox(&network(b"public"), &roles())
            .await
            .unwrap();
        let before = key_file(&home);
        script.hold_fetches();
        let read = handle.receive(
            receiver,
            crate::handle::MAX_RECEIVE_WAIT,
            MIN_RECEIVE_POLL_INTERVAL,
        );
        until(|| Script::count(&script.fetches) == 1).await;
        let change = handle.change_password(current(), new(NEW));

        drop(change);
        drop(read);
        handle.rotation_status().await.unwrap();

        assert_eq!(key_file(&home), before);
    })
    .await;
}

#[tokio::test]
async fn a_change_that_a_close_overtakes_is_closed_and_changes_nothing() {
    within(async {
        let (home, script) = (Home::new(), Script::new());
        let handle = start(&home, &script).await;
        let before = key_file(&home);
        script.hold_connects();
        let running = handle.publish_inbox(&network(b"public"), &roles());
        until(|| Script::count(&script.own_connects) == 1).await;
        let change = handle.change_password(current(), new(NEW));

        handle.close().await.unwrap();
        script.connect_gate.open();

        assert!(is_a_lost_node(&running.await));
        assert!(matches!(change.await, Err(HandleError::Closed)));
        assert_eq!(key_file(&home), before);
    })
    .await;
}

/// The hook runs on the owner thread once the change holds the lock of the profile, and lets it go
/// on only after the caller left and a close was asked.
#[tokio::test]
async fn a_change_that_started_runs_to_its_end_although_its_caller_left_and_a_close_came() {
    within(async {
        let (home, script) = (Home::new(), Script::new());
        let (started, has_started) = mpsc::channel();
        let (go_on, may_go_on) = mpsc::channel::<()>();
        let handle = start_after(&home, &script, move || {
            std::mem::forget(gap::when_a_change_starts(move || {
                started.send(()).unwrap();
                may_go_on.recv().unwrap();
            }));
        })
        .await;
        let change = handle.change_password(current(), new(NEW));
        until(|| has_started.try_recv().is_ok()).await;

        drop(change);
        let closing = handle.close();
        go_on.send(()).unwrap();
        closing.await.unwrap();

        assert!(opens_with(&home, NEW.as_bytes()));
        assert!(!opens_with(&home, PASSWORD));
    })
    .await;
}

#[tokio::test]
async fn of_two_changes_from_one_password_exactly_one_succeeds_and_its_password_opens() {
    within(async {
        let home = Home::new();
        let handle = start(&home, &Script::new()).await;
        let clone = handle.clone();
        let first = handle.change_password(current(), new(NEW));
        let second = clone.change_password(current(), new(OTHER_NEW));

        let (first, second) = tokio::join!(first, second);

        assert_eq!(first.unwrap(), PasswordChanged::Changed);
        assert_eq!(
            unchanged(second.unwrap_err()).unlock_refusal(),
            Some(UnlockRefusal::WrongPasswordOrFactor)
        );
        handle.close().await.unwrap();
        assert!(opens_with(&home, NEW.as_bytes()));
        assert!(!opens_with(&home, OTHER_NEW.as_bytes()));
    })
    .await;
}
