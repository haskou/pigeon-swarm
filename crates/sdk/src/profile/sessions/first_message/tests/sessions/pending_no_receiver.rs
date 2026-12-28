// SPDX-License-Identifier: AGPL-3.0-only
//! A text that is kept with no send (ADR 0021 section 2.6.2, "Pending"): the keep of
//! `Messenger::keep_text` moves an unsent text to the pending rows in one transaction or changes
//! nothing, seals nothing, and its text goes out by the pass of every kept text. Real profiles,
//! sessions and records; the node is the mesh double. That a live receiver refuses the call is in
//! `handle/tests/keep_text.rs`.

use pigeon_core::{
    history::{
        charge::{ROW_OVERHEAD, Scope, pointer_charge},
        row_id::RowId,
    },
    outbox::{
        MessageId as CoreMessageId,
        settings::{OutboxSettings, OutboxValues},
    },
};
use pigeon_crypto::log_forms::Watched;
use pigeon_proto::payload_envelope::MAX_TEXT_BYTES;
use pigeon_store::{
    error::{HistoryError, StoreError},
    history::{Direction, value_len},
    outbox::{NewUnsentText, PendingCopy, store_unsent_in},
};

use super::{
    confirmation::{alices_devices, alices_list},
    history::fill_to_the_conversation_bound,
    identity_change::{marks_a_change_of, verifies},
    outbox::smallest_device_cap,
    outbox_resend::texts_of,
    pending_scene::{Kept, MAX_AGE, parties, remove_own_device, start, two_devices},
    revoked_support::{key_of, learn},
    *,
};
use crate::{
    CopyOfRow, DeliveryState, DeviceDelivery, FailedReason, RowDelivery,
    error::{NotKept, UnsentRefused},
    messenger::{Delivery, HistoryRowId, KeptText, OutboxCap},
    profile::{HistoryWriteError, history::fault_hook, tests::log_capture::Capture},
};

/// Longer than an address waits after a failure.
const WAIT: Duration = Duration::from_hours(1);

/// Stores `text` as an unsent text of Alice for Bob.
fn stored(run: &Kept<'_>, text: &[u8]) -> HistoryRowId {
    let account = run.account.as_crypto();
    let profile = &run.alice.profile;
    let row = profile.store_unsent(account, &run.network, text, None);
    HistoryRowId::from_core(row.unwrap())
}

/// The keep of the unsent text `row`, as the owner thread runs it with no live receiver.
fn keep(run: &Kept<'_>, row: HistoryRowId) -> Result<KeptText, SdkError> {
    let unsent = run.messenger.read_unsent(run.account.as_bytes(), row)?;
    run.messenger.keep_text(run.account.as_crypto(), &unsent)
}

/// Stores `text` and keeps it.
fn kept(run: &Kept<'_>, text: &[u8]) -> HistoryRowId {
    let row = stored(run, text);
    assert_eq!(keep(run, row).unwrap().history_row(), row);
    row
}

/// Every row of `owner` whose name starts with `prefix`.
fn rows(owner: &Party, prefix: &str) -> Vec<(String, Vec<u8>)> {
    let mut rows = every_row_of(owner);
    rows.retain(|(name, _)| name.starts_with(prefix));
    rows
}

fn unsent_rows(owner: &Party) -> Vec<(String, Vec<u8>)> {
    rows(owner, "outbox.u.v1.")
}

/// Where the copies of the message `row` are, by ascending device.
fn copies(run: &Kept<'_>, row: HistoryRowId) -> Vec<CopyOfRow> {
    let mut read = run.messenger.delivery_of_rows(&[row]).unwrap();
    let Ok(RowDelivery::Copies { devices, copies }) = read.remove(0) else {
        panic!("the message has a row");
    };
    assert_eq!(usize::from(devices), copies.len());
    copies.iter().map(DeviceDelivery::copy).collect()
}

const PENDING: CopyOfRow = CopyOfRow::State(DeliveryState::Pending);
const SENT: CopyOfRow = CopyOfRow::State(DeliveryState::Sent);

/// The texts kept for the first device of `bob`.
fn pending_of(alice: &Party, bob: &Party) -> Vec<PendingCopy> {
    let address = SessionRecordAddress::of(&bob.remote()).unwrap();
    alice.profile.pending_copies(&address).unwrap()
}

/// The texts of Alice that reached the intro queue of `bob`, in the order they arrived.
fn arrived(run: &Kept<'_>, bob: &Party) -> Vec<String> {
    let intros = run.mesh.stored_intros();
    let texts = intros.iter().map(|intro| {
        let read = open(bob, &intro.blob).unwrap();
        String::from_utf8(read.as_slice().to_vec()).unwrap()
    });
    texts.collect()
}

/// What refuses a keep.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refused {
    OwnDeviceRemoved,
    NoActiveDevice,
    NotAccepted,
    ChangedKeysOfAVerifiedContact,
    ChangedKeys,
    FullConversation,
    FullProfile,
    FullDevice,
    FullAccount,
}

/// Leaves room in the conversation with `bob` for `text` to one device, and for no more devices.
fn leave_room_for_one_device(alice: &Party, bob: &Party, text: &[u8]) {
    let (profile, account) = (&alice.profile, bob.account_id());
    fill_to_the_conversation_bound(alice, bob);
    profile.delete_history_crypto(&account).unwrap();
    let charge = |length: usize| ROW_OVERHEAD + pointer_charge(1) + value_len(length);
    let left = || {
        let usage = profile.history_usage(&account).unwrap();
        usage.conversation_bound() - usage.conversation_charged()
    };
    let longest = "x".repeat(MAX_TEXT_BYTES);
    let wanted = charge(text.len());
    while left() > charge(MAX_TEXT_BYTES) + charge(0) + wanted {
        let full = profile.record_sent_text(&account, longest.as_bytes());
        assert_eq!(full, None);
    }
    while left() > wanted {
        let most = left() - wanted - charge(0);
        let rest = usize::try_from(most).unwrap().min(MAX_TEXT_BYTES / 2);
        let written = profile.record_sent_text(&account, "x".repeat(rest).as_bytes());
        assert_eq!(written, None);
    }
    assert_eq!(left(), wanted);
}

/// Queues `count` copies to the first device of `bob`.
fn plant_copies(alice: &Party, bob: &Party, count: u8) {
    let now = alice.profile.outbox_now().unwrap();
    for number in 0..count {
        let id = CoreMessageId::from_bytes([number + 1; 16]);
        alice
            .profile
            .plant_queued_copy_for_tests(&bob.remote(), id, now);
    }
}

/// Stores an unsent text for `account` with no look at the contact, as for one that was accepted
/// at the press and is not any more.
fn plant_unsent(alice: &Party, account: &AccountId, text: &[u8]) -> HistoryRowId {
    let settings = alice.profile.outbox_settings();
    let new = NewUnsentText {
        id: RowId::fresh(),
        time_ms: 1,
        network: b"public",
        text,
    };
    alice
        .profile
        .database
        .transaction(|transaction| store_unsent_in(transaction, &settings, account, &new, None))
        .unwrap();
    HistoryRowId::from_core(new.id)
}

/// Has the keep of the unsent text `row` of `run` refused for `why`, and gives its error. Bob has
/// the devices `bob` and `second`.
fn refuse(why: Refused, run: &Kept<'_>, bob: &Party, second: &Party) -> SdkError {
    let alice = run.alice;
    match why {
        Refused::OwnDeviceRemoved => {
            remove_own_device(alice);
            SdkError::OwnDeviceRemoved
        }
        Refused::NoActiveDevice => {
            let mut devices = alices_devices(bob);
            let (first, other) = (key_of(bob), key_of(second));
            devices.add(second.account.device_id(), other).unwrap();
            for key in [first, other] {
                devices.revoke(&key).unwrap();
            }
            let list = alices_list(bob, FIRST_VERSION + 2, &devices);
            learn(alice, bob, &list).unwrap();
            SdkError::NoActiveDevice
        }
        Refused::NotAccepted => NotKept::NotAccepted.into(),
        Refused::ChangedKeysOfAVerifiedContact => {
            verifies(alice, bob);
            marks_a_change_of(&alice.profile, bob);
            SdkError::VerifiedIdentityChanged
        }
        Refused::ChangedKeys => {
            marks_a_change_of(&alice.profile, bob);
            NotKept::IdentityChanged.into()
        }
        Refused::FullConversation => SdkError::HistoryWrite(HistoryWriteError::ConversationFull),
        Refused::FullProfile => SdkError::HistoryWrite(HistoryWriteError::ProfileFull),
        Refused::FullDevice => {
            alice.profile.set_outbox_settings(smallest_device_cap());
            plant_copies(alice, bob, 16);
            SdkError::OutboxFull(OutboxCap::Device)
        }
        Refused::FullAccount => {
            // The unsent text holds the last place, which is one device short for the keep.
            plant_copies(alice, bob, 15);
            let values = OutboxValues {
                per_device: 16,
                per_account: 16,
                total: 32,
                ..OutboxValues::default()
            };
            alice
                .profile
                .set_outbox_settings(OutboxSettings::new(values).unwrap());
            SdkError::OutboxFull(OutboxCap::Account)
        }
    }
}

#[tokio::test]
async fn a_keep_that_is_refused_changes_nothing() {
    for why in [
        Refused::OwnDeviceRemoved,
        Refused::NoActiveDevice,
        Refused::NotAccepted,
        Refused::ChangedKeysOfAVerifiedContact,
        Refused::ChangedKeys,
        Refused::FullConversation,
        Refused::FullProfile,
        Refused::FullDevice,
        Refused::FullAccount,
    ] {
        let clock = start();
        let (alice, bob, second, node, _directory) = two_devices(&clock).await;
        let run = if why == Refused::NotAccepted {
            Box::pin(Kept::looked_up(&alice, &bob, node, clock)).await
        } else {
            Box::pin(Kept::stored(&alice, &bob, node, clock)).await
        };
        if why == Refused::FullConversation {
            leave_room_for_one_device(&alice, &bob, b"to bob");
        }
        let row = plant_unsent(&alice, &bob.account_id(), b"to bob");
        let expected = refuse(why, &run, &bob, &second);
        let (before, requests) = (every_row_of(&alice), run.requests());
        let fault = (why == Refused::FullProfile).then(|| {
            fault_hook::set(|| {
                Err(StoreError::History(HistoryError::HistoryFull(
                    Scope::Profile,
                )))
            })
        });

        let refused = keep(&run, row);
        drop(fault);

        assert_eq!(refused.unwrap_err(), expected, "{why:?}");
        assert_eq!(every_row_of(&alice), before, "{why:?}: nothing changed");
        assert_eq!(unsent_rows(&alice).len(), 1, "{why:?}: the text stays");
        assert_eq!(run.pending_names().len(), 0, "{why:?}");
        assert_eq!(run.requests(), requests, "{why:?}: no node was asked");
        if why == Refused::FullConversation {
            let one_device = alice.profile.record_sent_text(&bob.account_id(), b"to bob");
            assert_eq!(one_device, None, "one device less has room");
        }
    }
}

/// The history row, then the pending rows: a keep that fails at either leaves the unsent text, and
/// the same call works once the cause is gone.
#[tokio::test]
async fn a_failure_at_any_write_of_the_keep_leaves_the_unsent_text() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let run = Kept::stored(&alice, &bob, node, clock).await;
    let row = stored(&run, b"to bob");
    let before = every_row_of(&alice);

    let fault = fault_hook::set(|| Err(StoreError::BackendFault(None)));
    let failed = keep(&run, row).unwrap_err();
    drop(fault);

    let unavailable = SdkError::HistoryWrite(HistoryWriteError::Unavailable);
    assert_eq!(failed, unavailable);
    assert_eq!(every_row_of(&alice), before);

    alice.profile.set_outbox_settings(smallest_device_cap());
    plant_copies(&alice, &bob, 16);
    let before = every_row_of(&alice);
    let failed = keep(&run, row).unwrap_err();
    assert_eq!(failed, SdkError::OutboxFull(OutboxCap::Device));
    assert_eq!(every_row_of(&alice), before);

    alice.profile.set_outbox_settings(OutboxSettings::default());
    assert_eq!(keep(&run, row).unwrap().history_row(), row);
    assert_eq!(unsent_rows(&alice), []);
    let texts = [("to bob".to_owned(), Direction::Sent)];
    assert_eq!(texts_of(&alice, &bob), texts);
    assert_eq!(copies(&run, row), [PENDING]);
    let again = keep(&run, row).unwrap_err();
    assert_eq!(again, UnsentRefused::NotThere.into());
}

#[tokio::test]
async fn a_keep_seals_nothing_and_its_row_is_the_one_of_a_send_that_kept_its_text() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Kept::stored(&alice, &bob, node, clock).await;
    // A session exists, so a seal would move its row.
    let earlier = run.send(b"before").await.unwrap().copies()[0].id;
    let sessions = rows(&alice, "session.");
    assert_eq!(sessions.len(), 1, "one device, one session");
    let row = stored(&run, b"with no send");
    run.pass(Duration::from_hours(24 * 8));
    run.down();
    let requests = run.requests();

    assert_eq!(keep(&run, row).unwrap().history_row(), row);

    assert_eq!(rows(&alice, "session."), sessions, "the ratchet stands");
    assert_eq!(run.requests(), requests, "no node was asked");
    let by_send = run.send(b"by a send").await.unwrap();
    assert!(matches!(by_send.devices(), [(_, Delivery::Queued)]));
    assert_eq!(rows(&alice, "session."), sessions);
    let now = alice.profile.outbox_now().unwrap();
    let pending = pending_of(&alice, &bob);
    let [first, second] = pending.as_slice() else {
        panic!("two texts wait");
    };
    for copy in [first, second] {
        assert_eq!(copy.enqueued_at(), now, "not the time of the press");
        assert_eq!(copy.network(), b"public");
    }
    assert_eq!(first.history_index() + 1, second.history_index());
    let page = alice.profile.history_page(&bob.account_id(), None, 2);
    for message in page.unwrap().messages() {
        assert_eq!(message.time_ms() / 1000, now);
    }

    run.up();
    let report = run.resend().await.unwrap();

    assert_eq!(report.sent(), 2, "one pass sends both");
    assert_eq!(copies(&run, row), [SENT]);
    assert_eq!(
        run.state(&by_send.copies()[0].id),
        Some(DeliveryState::Sent)
    );
    // The first message was sent eight days before the pass and nobody acknowledged it.
    assert_eq!(report.failed(), 1);
    assert!(matches!(
        run.state(&earlier),
        Some(DeliveryState::Failed(_))
    ));
}

#[tokio::test]
async fn a_text_kept_seven_days_before_the_pass_ends_as_expired_with_no_node_asked() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Kept::stored(&alice, &bob, node, clock).await;
    let row = kept(&run, b"to bob");
    run.pass(MAX_AGE);
    let requests = run.requests();

    let report = run.resend().await.unwrap();

    assert_eq!((report.failed(), report.sent()), (1, 0));
    let expired = DeliveryState::Failed(FailedReason::Expired);
    assert_eq!(copies(&run, row), [CopyOfRow::State(expired)]);
    assert_eq!(run.requests(), requests, "no node of the contact was asked");
}

#[tokio::test]
async fn texts_kept_with_no_send_arrive_before_the_next_send_and_in_order() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Kept::stored(&alice, &bob, node, clock).await;
    let (first, second) = (kept(&run, b"first"), kept(&run, b"second"));
    let third = stored(&run, b"third");

    let sent = run
        .messenger
        .send_unsent(&mut run.inbox, &run.card, third)
        .await
        .unwrap();

    assert!(matches!(sent.devices(), [(_, Delivery::Intro)]), "{sent:?}");
    for row in [first, second, third] {
        assert_eq!(copies(&run, row), [SENT]);
    }
    let again = run.resend().await.unwrap();
    assert_eq!(again.sent(), 0, "each goes once");
    assert_eq!(arrived(&run, &bob), ["first", "second", "third"]);
}

/// The node answers and has no bundle of the first device: nothing is sealed for it, so its text
/// waits, also when a later text is sent.
#[tokio::test]
async fn a_text_whose_bundle_every_node_refuses_still_waits_and_nothing_overtakes_it() {
    let clock = start();
    let (alice, bob, _second, node, without_the_first) = two_devices(&clock).await;
    let mut run = Kept::stored(&alice, &bob, node, clock).await;
    let row = kept(&run, b"kept");
    let with_the_first = std::mem::replace(&mut *run.directory.lock().unwrap(), without_the_first);

    let report = run.resend().await.unwrap();

    assert_eq!(
        (report.sent(), report.still_queued(), report.failed()),
        (1, 1, 0),
        "{report:?}"
    );
    assert_eq!(copies(&run, row), [PENDING, SENT]);
    let now = std::time::UNIX_EPOCH + Duration::from_secs(alice.profile.outbox_now().unwrap());
    assert!(
        report.next_attempt().unwrap() > now + Duration::from_secs(1),
        "the address waits"
    );
    let bundles = |run: &Kept<'_>| {
        let directory = run.directory.lock().unwrap();
        let requests = directory.requests.iter();
        requests
            .filter(|request| matches!(request, DirectoryRequest::FetchBundle { .. }))
            .count()
    };
    let asked = bundles(&run);
    let waiting = run.resend().await.unwrap();
    assert_eq!((waiting.sent(), waiting.failed()), (0, 0));
    assert_eq!(bundles(&run), asked, "no bundle is asked for meanwhile");

    let later = run.send(b"later").await.unwrap();

    assert!(
        matches!(later.devices(), [(_, Delivery::Queued), _]),
        "{later:?}"
    );
    assert_eq!(copies(&run, row)[0], PENDING);
    assert_eq!(pending_of(&alice, &bob).len(), 2);

    run.swap_directory(with_the_first);
    run.pass(WAIT);
    let before = run.mesh.stored_intros().len();
    run.resend().await.unwrap();
    let texts: Vec<String> = run.mesh.stored_intros()[before..]
        .iter()
        .filter_map(|intro| open(&bob, &intro.blob).ok())
        .map(|read| String::from_utf8(read.as_slice().to_vec()).unwrap())
        .collect();
    assert_eq!(texts, ["kept", "later"]);
}

#[tokio::test]
async fn no_log_line_names_a_text_kept_with_no_send_or_where_it_goes() {
    let capture = Capture::install();
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let run = Kept::stored(&alice, &bob, node, clock).await;
    let planted = "a planted text that no log may print";
    let row = kept(&run, planted.as_bytes());
    let refused = stored(&run, b"second planted text");
    marks_a_change_of(&alice.profile, &bob);
    assert!(keep(&run, refused).is_err());
    remove_own_device(&alice);
    assert!(keep(&run, refused).is_err());
    let account = bob.account_id();
    let watched = [
        Watched::text("text", planted),
        Watched::text("second text", "second planted text"),
        Watched::bytes("row", row.as_bytes()),
        Watched::bytes("second row", refused.as_bytes()),
        Watched::bytes("account", account.as_bytes()),
        Watched::text("network", "public"),
    ];

    capture.assert_prints_none_of(&watched);

    // The control: the capture sees a line that does print the text.
    tracing::warn!(text = planted, "control line");
    assert!(
        !capture.leaks(&watched).is_empty(),
        "the capture sees a planted text"
    );
}
