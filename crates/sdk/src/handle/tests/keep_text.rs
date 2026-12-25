// SPDX-License-Identifier: AGPL-3.0-only
//! A text that is kept with no open inbox (ADR 0021 section 2.6.2, "Pending"): `Handle::keep_text`
//! moves an unsent text to the pending rows while no receiver of its network is live, asks no node
//! and waits for nothing. The profile and its keys are real; the node is the connector double. What
//! the profile itself refuses is in `first_message/tests/sessions/pending_no_receiver.rs`.

use std::{collections::BTreeMap, sync::Arc, time::Duration};

use pigeon_crypto::{
    clock::{Clock, timeout},
    mothers,
};
use pigeon_platform::{clock::SystemClock, monotonic::ManualMonotonicClock, timer::TokioTimer};

use super::{
    contact_list::{added, home_with, of},
    fixture::{Home, card_of, network, roles, runtime, start, until, within},
    net::{Net, OpensAtTheEnd, Script},
    recheck::{Removal, connections, removal},
    usernames::bob,
};
use crate::{
    CopyOfRow, DeliveryState, DeviceDelivery, NetworkId, Profile, RecheckSettings, RowDelivery,
    StoredUnsentText,
    error::{NotKept, SdkError, UnsentRefused},
    handle::{
        ContactListPageSize, Handle, HandleError, HandleLimits, HistoryPageSize, OutgoingText,
        ToSendRow,
    },
    identifiers::AccountId,
    mailbox_vault::{
        MailboxVault as _, RegisteredAt as _,
        tests::{handed_out_round, mailbox},
    },
    messenger::{HistoryRowId, KeptText, Messenger, RotationGrantDelivery},
    new_device_draft::ProfileEnvironment,
    own_recheck::NetworkNodes,
    profile::devices::own_observation::tests::{PASSWORD, Scene},
    test_profile_net::{ADDRESS_TWO, Peer, address},
    test_support::mesh::Mesh,
};

/// More than a keep takes, and less than a send waits for the first check of the own device list.
const NO_WAIT: Duration = Duration::from_secs(5);

fn bob_id() -> AccountId {
    of(&bob())
}

fn public() -> NetworkId {
    network(b"public")
}

/// A home that holds Bob as an accepted contact and never opened an inbox.
fn home_with_bob() -> Home {
    home_with(|profile| drop(added(profile, mothers::provisioning_b())))
}

/// As [`home_with_bob`], and an earlier run opened the inbox of `public`.
async fn opened_before() -> Home {
    let home = home_with_bob();
    let handle = start(&home, &Script::new()).await;
    let _ = handle.publish_inbox(&public(), &roles()).await.unwrap();
    handle.close().await.unwrap();
    home
}

/// Stores `text` for Bob as an unsent text of `network`.
async fn stored_in(handle: &Handle, network: &NetworkId, text: &str) -> HistoryRowId {
    let text = OutgoingText::new(text.as_bytes().to_vec()).unwrap();
    let stored = handle.store_unsent(&bob_id(), network, text, None);
    stored.await.unwrap().history_row()
}

async fn stored(handle: &Handle, text: &str) -> HistoryRowId {
    stored_in(handle, &public(), text).await
}

/// The ids of the unsent texts of Bob.
async fn unsent(handle: &Handle) -> Vec<HistoryRowId> {
    let read = handle.unsent_texts(&bob_id()).await.unwrap();
    assert_eq!(read.unreadable(), 0);
    read.texts()
        .iter()
        .map(StoredUnsentText::history_row)
        .collect()
}

/// The texts of the conversation with Bob and their ids, newest first.
async fn conversation(handle: &Handle) -> Vec<(HistoryRowId, Vec<u8>)> {
    let page = handle.history_page(&bob_id(), None, HistoryPageSize::default());
    let page = page.await.unwrap();
    page.messages()
        .iter()
        .map(|message| (message.id(), message.text().to_vec()))
        .collect()
}

/// The accounts that have something to send.
async fn to_send(handle: &Handle) -> Vec<AccountId> {
    let page = handle.contacts_to_send(None, ContactListPageSize::default());
    let page = page.await.unwrap();
    page.rows().iter().map(ToSendRow::account_id).collect()
}

/// The text of `row` is in the history alone and waits for the one device of Bob.
async fn assert_waits(handle: &Handle, row: HistoryRowId, text: &[u8]) {
    assert_eq!(conversation(handle).await, [(row, text.to_vec())]);
    assert_eq!(unsent(handle).await, []);
    let delivery = handle.delivery_of_rows(vec![row]).await.unwrap();
    let [Ok(RowDelivery::Copies { devices: 1, copies })] = delivery.as_slice() else {
        panic!("one device: {delivery:?}");
    };
    let states: Vec<CopyOfRow> = copies.iter().map(DeviceDelivery::copy).collect();
    assert_eq!(states, [CopyOfRow::State(DeliveryState::Pending)]);
    assert_eq!(to_send(handle).await, [bob_id()]);
}

/// The error of the messenger that a keep answers with.
fn sdk_error(answer: Result<KeptText, HandleError>) -> SdkError {
    match answer {
        Err(HandleError::Sdk(error)) => error,
        other => panic!("no error of the messenger: {other:?}"),
    }
}

/// The rows of the outbox and of the history of `profile`: all that a keep writes.
fn texts_of(profile: &Profile) -> BTreeMap<String, Vec<u8>> {
    let mut rows = Scene::every_record(profile);
    rows.retain(|name, _| name.starts_with("outbox.") || name.starts_with("history."));
    rows
}

#[tokio::test]
async fn a_text_is_kept_with_no_inbox_open_and_reads_the_same_after_a_reopen() {
    within(async {
        let (home, script) = (opened_before().await, Script::new());
        // No dial may come: the own mailbox panics at one and the directory refuses it.
        script.panic_on_connect();
        script.refuse_directory();
        let handle = start(&home, &script).await;
        let row = stored(&handle, "to bob").await;

        let kept = handle.keep_text(&bob_id(), row).await.unwrap();

        assert_eq!(kept.history_row(), row);
        assert_waits(&handle, row, b"to bob").await;
        assert_eq!(connections(&script), [0; 3], "no node was asked");
        handle.close().await.unwrap();
        let again = start(&home, &script).await;
        assert_waits(&again, row, b"to bob").await;
        assert_eq!(connections(&script), [0; 3]);
    })
    .await;
}

#[tokio::test]
async fn a_live_receiver_of_the_network_refuses_the_keep_until_it_is_closed() {
    within(async {
        let home = home_with_bob();
        let handle = start(&home, &Script::new()).await;
        let row = stored(&handle, "to bob").await;
        handle.close().await.unwrap();
        let before = texts_of(&home.open_here().unwrap());
        let handle = start(&home, &Script::new()).await;
        let _ = handle.publish_inbox(&public(), &roles()).await.unwrap();

        let refused = handle.keep_text(&bob_id(), row).await;

        assert!(
            matches!(refused, Err(HandleError::ReceiverExists)),
            "{refused:?}"
        );
        handle.close().await.unwrap();
        assert_eq!(texts_of(&home.open_here().unwrap()), before);
        let handle = start(&home, &Script::new()).await;
        let receiver = handle.publish_inbox(&public(), &roles()).await.unwrap();
        let refused = handle.keep_text(&bob_id(), row).await;
        assert!(matches!(refused, Err(HandleError::ReceiverExists)));
        assert_eq!(conversation(&handle).await, []);
        assert_eq!(unsent(&handle).await, [row]);
        assert_eq!(to_send(&handle).await, []);
        handle.close_receiver(receiver).await.unwrap();
        let kept = handle.keep_text(&bob_id(), row).await.unwrap();
        assert_eq!(kept.history_row(), row);
        assert_waits(&handle, row, b"to bob").await;
    })
    .await;
}

#[tokio::test]
async fn a_live_receiver_of_another_network_does_not_refuse_the_keep() {
    within(async {
        let home = opened_before().await;
        let handle = start(&home, &Script::new()).await;
        let _ = handle
            .publish_inbox(&network(b"private"), &roles())
            .await
            .unwrap();
        let row = stored(&handle, "to bob").await;

        let _ = handle.keep_text(&bob_id(), row).await.unwrap();

        assert_waits(&handle, row, b"to bob").await;
    })
    .await;
}

#[tokio::test]
async fn a_row_that_names_no_unsent_text_of_the_account_is_refused_and_changes_nothing() {
    Box::pin(within(async {
        let home = home_with(|profile| {
            drop(added(profile, mothers::provisioning_b()));
            drop(added(profile, mothers::provisioning_c()));
        });
        let carol = of(&Peer::new(mothers::provisioning_c()));
        let handle = start(&home, &Script::new()).await;
        let receiver = handle.publish_inbox(&public(), &roles()).await.unwrap();
        let sent = stored(&handle, "sent").await;
        let card = card_of(bob_id().as_crypto());
        let _ = handle.send_unsent(receiver, &card, sent).await.unwrap();
        handle.close_receiver(receiver).await.unwrap();
        let kept = stored(&handle, "kept").await;
        let _ = handle.keep_text(&bob_id(), kept).await.unwrap();
        let deleted = stored(&handle, "deleted").await;
        handle.delete_unsent(deleted).await.unwrap();
        let waits = stored(&handle, "waits").await;
        handle.close().await.unwrap();
        let before = texts_of(&home.open_here().unwrap());

        let handle = start(&home, &Script::new()).await;
        for (what, account, row, why) in [
            ("kept", bob_id(), kept, UnsentRefused::NotThere),
            ("sent", bob_id(), sent, UnsentRefused::NotThere),
            ("deleted", bob_id(), deleted, UnsentRefused::NotThere),
            ("of Bob", carol, waits, UnsentRefused::OtherAccount),
        ] {
            let refused = sdk_error(handle.keep_text(&account, row).await);
            assert_eq!(refused, SdkError::UnsentRefused(why), "{what}");
        }
        // With a live receiver too: the row is read first.
        let _ = handle.publish_inbox(&public(), &roles()).await.unwrap();
        let refused = sdk_error(handle.keep_text(&bob_id(), kept).await);
        assert_eq!(refused, UnsentRefused::NotThere.into());

        handle.close().await.unwrap();
        assert_eq!(texts_of(&home.open_here().unwrap()), before);
    }))
    .await;
}

/// `home` keeps no text of `network`, because no node is known to have held an inbox of it.
async fn assert_no_inbox(home: &Home, network: &NetworkId) {
    let handle = start(home, &Script::new()).await;
    let row = stored_in(&handle, network, "to bob").await;
    handle.close().await.unwrap();
    let before = texts_of(&home.open_here().unwrap());
    let handle = start(home, &Script::new()).await;

    let refused = sdk_error(handle.keep_text(&bob_id(), row).await);

    assert_eq!(refused, NotKept::NoInbox.into());
    handle.close().await.unwrap();
    assert_eq!(texts_of(&home.open_here().unwrap()), before);
}

#[tokio::test]
async fn a_network_with_no_inbox_that_a_node_held_keeps_no_text() {
    Box::pin(within(async {
        assert_no_inbox(&home_with_bob(), &public()).await;

        // A first open creates the mailbox before it dials, so the mailbox alone proves nothing.
        let home = home_with_bob();
        let created = home.open_here().unwrap();
        drop(created.create(&public(), &SystemClock).unwrap());
        drop(created);
        assert_no_inbox(&home, &public()).await;

        assert_no_inbox(&opened_before().await, &network(b"private")).await;
    }))
    .await;
}

/// A rotation deletes the records of the old version before any node is asked, so a round that ran
/// with the node away leaves the mailbox with no record of a node.
#[tokio::test]
async fn a_rotation_that_ran_with_the_node_away_does_not_refuse_the_keep() {
    Box::pin(within(async {
        let (scene, _round) = handed_out_round();
        drop(added(&scene.profile, mothers::provisioning_b()));
        scene
            .profile
            .mark_at(&mailbox(&scene), &address(1))
            .unwrap();
        let mesh: Mesh = Mesh::default();
        mesh.take_class_u_down();
        let clock: Arc<dyn Clock> = Arc::new(scene.clock.wall_clock());
        let messenger = Messenger::new(mesh, &scene.profile, clock).unwrap();
        let roles = roles();
        let queue = RotationGrantDelivery::new(&messenger, &roles);
        messenger
            .run_due_rotations(&public(), &roles, &queue)
            .await
            .unwrap();
        drop(messenger);
        let records = Scene::every_record(&scene.profile);
        assert!(
            !records
                .keys()
                .any(|name| name.starts_with("mailbox.registered.")),
            "the round deleted the record of the node"
        );
        assert_eq!(mailbox(&scene).registration_version(), 2);
        let Scene {
            directory: _directory,
            path,
            profile,
            clock,
            ..
        } = scene;
        drop(profile);
        let open = move || {
            let environment = ProfileEnvironment::for_open().with_wall_clock(clock.wall_clock());
            Profile::open_existing_in(&path, PASSWORD.as_bytes(), &environment)
        };
        let handle = Handle::spawn_on(
            runtime(),
            HandleLimits::default(),
            Arc::new(SystemClock),
            Net(Script::new()),
            open,
        );
        let handle = handle.await.unwrap();
        let row = stored(&handle, "to bob").await;

        let kept = handle.keep_text(&bob_id(), row).await.unwrap();

        assert_eq!(kept.history_row(), row);
        assert_waits(&handle, row, b"to bob").await;
    }))
    .await;
}

/// A handle on the profile of `removal`, whose own device list is held, so a check has a list to
/// ask for. Its timers run on real time.
async fn handle_of(removal: &Removal, script: &Arc<Script>) -> Handle {
    let open = removal.opener(&ManualMonotonicClock::stopped());
    let net = Net(Arc::clone(script));
    let clock = Arc::new(SystemClock);
    let handle = Handle::spawn_on(runtime(), HandleLimits::default(), clock, net, open);
    handle.await.unwrap()
}

#[tokio::test]
async fn the_keep_does_not_wait_for_the_first_check_of_the_own_devices() {
    Box::pin(within(async {
        let (removal, script) = (removal(), Script::new());
        let profile = removal.opener(&ManualMonotonicClock::stopped())().unwrap();
        drop(added(&profile, mothers::provisioning_b()));
        drop(profile);
        let handle = handle_of(&removal, &script).await;
        let _ = handle.publish_inbox(&public(), &roles()).await.unwrap();
        handle.close().await.unwrap();
        script.hold_directory();
        let _opens = OpensAtTheEnd(&script.directory_gate);
        let handle = handle_of(&removal, &script).await;
        let row = stored(&handle, "to bob").await;
        let nodes = NetworkNodes::new(public(), vec![ADDRESS_TWO.to_owned()]);
        let asked = Script::count(&script.directory_connects);
        let passed = Script::count(&script.directory_passed);
        handle
            .start_own_list_recheck(vec![nodes], RecheckSettings::default())
            .await
            .unwrap();
        until(|| Script::count(&script.directory_connects) > asked).await;

        let kept = timeout(&TokioTimer, NO_WAIT, handle.keep_text(&bob_id(), row)).await;

        let kept = kept.expect("the keep does not wait").unwrap();
        assert_eq!(kept.history_row(), row);
        assert_eq!(
            Script::count(&script.directory_passed),
            passed,
            "the check still waits for its node"
        );
    }))
    .await;
}

#[tokio::test]
async fn a_keep_whose_caller_left_leaves_the_text_in_one_place() {
    within(async {
        let home = opened_before().await;
        let handle = start(&home, &Script::new()).await;
        let row = stored(&handle, "to bob").await;

        drop(handle.keep_text(&bob_id(), row));

        // The next command runs after the keep, which nothing cuts.
        assert_waits(&handle, row, b"to bob").await;
    })
    .await;
}
