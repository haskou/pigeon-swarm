// SPDX-License-Identifier: AGPL-3.0-only
//! The send of an unsent text (ADR 0021 section 2.6.2, "Unsent"): the commit that writes its
//! history row ends it, a send that stored nothing leaves it as it was, and one that was deleted
//! while its send ran never leaves. Real profiles, sessions and rows; the node is the mesh double.

mod deleted;
mod refused;
mod room;

use std::sync::atomic::Ordering;

use pigeon_core::outbox::MessageId as CoreMessageId;
use pigeon_store::{error::StoreError, history::Direction};

use super::{
    outbox::smallest_device_cap,
    outbox_paths::roles,
    outbox_resend::texts_of,
    pending_scene::{Kept, parties, start, two_devices},
    send_conflict::OtherHandle,
    *,
};
use crate::{
    DeliveryState,
    error::UnsentRefused,
    messenger::{Delivery, HistoryRowId, OutboxCap, SendReport},
    profile::{HistoryWriteError, history::fault_hook, sessions::device_send::test_hook},
};

/// Every row of `owner` whose name starts with `prefix`.
fn rows(owner: &Party, prefix: &str) -> Vec<(String, Vec<u8>)> {
    let mut rows = every_row_of(owner);
    rows.retain(|(name, _)| name.starts_with(prefix));
    rows
}

/// The rows of the unsent texts of `owner`.
fn unsent_rows(owner: &Party) -> Vec<(String, Vec<u8>)> {
    rows(owner, "outbox.u.v1.")
}

/// Stores `text` as an unsent text of Alice for Bob.
fn stored(run: &Kept<'_>, text: &[u8]) -> HistoryRowId {
    let account = run.account.as_crypto();
    let row = run
        .alice
        .profile
        .store_unsent(account, &run.network, text, None);
    HistoryRowId::from_core(row.unwrap())
}

async fn send_unsent(run: &mut Kept<'_>, row: HistoryRowId) -> Result<SendReport, SdkError> {
    run.messenger
        .send_unsent(&mut run.inbox, &run.card, row)
        .await
}

/// Queues `count` copies to `device` that no send of the test made, with ids of `series`.
fn plant_copies(profile: &Profile, device: &RemoteDevice, series: u8, count: u8) {
    let now = profile.outbox_now().unwrap();
    for number in 0..count {
        let mut id = [series; 16];
        id[15] = number;
        profile.plant_queued_copy_for_tests(device, CoreMessageId::from_bytes(id), now);
    }
}

/// The one message of the conversation is the text of `row`, and the unsent text is gone.
fn assert_sent_once(alice: &Party, bob: &Party, row: HistoryRowId, text: &str) {
    assert_eq!(
        texts_of(alice, bob),
        [(text.to_owned(), Direction::Sent)],
        "the history has the text once"
    );
    let id = pigeon_crypto::hex::encode(row.as_bytes());
    let pointers = rows(alice, "history.v1.i.");
    assert!(
        matches!(pointers.as_slice(), [(name, _)] if name.contains(&id)),
        "under the id of the unsent text"
    );
    assert_eq!(unsent_rows(alice), [], "the unsent text ended");
}

/// The rows of the history, of the sessions and of the copies of `owner`, and how many blobs reached
/// a node: what a send that never left changes nothing of.
fn left_by(run: &Kept<'_>) -> (Vec<(String, Vec<u8>)>, usize) {
    let mut rows = every_row_of(run.alice);
    rows.retain(|(name, _)| {
        let copies = name.starts_with("outbox.") && !name.starts_with("outbox.u.v1.");
        copies || name.starts_with("session.") || name.starts_with("history.")
    });
    let blobs = run.mesh.intro_attempts() + run.mesh.all_put_attempts();
    (rows, blobs)
}

/// How the first copy of a send is made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FirstCopy {
    Sealed,
    Kept,
}

/// Faults of the commit of the first copy to `devices`, all of the account of the first one: the
/// history row and the copy, which are written after the unsent text ended in that transaction.
async fn faults_leave_the_text(first: FirstCopy, run: &mut Kept<'_>, devices: &[&Party]) {
    let (alice, bob) = (run.alice, devices[0]);
    if first == FirstCopy::Kept {
        run.down();
    }
    let row = stored(run, b"to bob");
    let (unsent, before) = (unsent_rows(alice), left_by(run));

    let fault = fault_hook::set(|| Err(StoreError::BackendFault(None)));
    let failed = send_unsent(run, row).await.unwrap_err();
    drop(fault);

    let expected = SdkError::HistoryWrite(HistoryWriteError::Unavailable);
    assert_eq!(failed, expected, "{first:?}");
    assert_eq!(unsent_rows(alice), unsent, "{first:?}: the text stays");
    assert_eq!(left_by(run), before, "{first:?}: nothing else is there");
    let report = send_unsent(run, row).await.unwrap();
    assert_eq!(report.history_row(), Some(row));
    assert_sent_once(alice, bob, row, "to bob");

    // Other copies take the room of every device between the check and the commit.
    alice.profile.set_outbox_settings(smallest_device_cap());
    let row = stored(run, b"no room");
    let unsent = unsent_rows(alice);
    let blobs = left_by(run).1;
    let other = OtherHandle::of(alice, bob);
    let holders: Vec<RemoteDevice> = devices.iter().map(|device| device.remote()).collect();
    let mut left = Some(holders);
    let mut plant = move || {
        for (series, holder) in (100..).zip(left.take().into_iter().flatten()) {
            plant_copies(&other.profile, &holder, series, 16);
        }
    };
    let hook = match first {
        FirstCopy::Sealed => Some(test_hook::set(plant)),
        FirstCopy::Kept => {
            plant();
            None
        }
    };
    let failed = send_unsent(run, row).await.unwrap_err();
    drop(hook);

    assert_eq!(failed, SdkError::OutboxFull(OutboxCap::Device), "{first:?}");
    assert_eq!(unsent_rows(alice), unsent, "{first:?}: the text stays");
    assert_eq!(texts_of(alice, bob).len(), 1, "{first:?}: and has no row");
    assert_eq!(left_by(run).1, blobs, "{first:?}: no blob left");
}

#[tokio::test]
async fn the_history_row_and_the_end_of_the_unsent_text_are_one_commit() {
    for first in [FirstCopy::Sealed, FirstCopy::Kept] {
        let clock = start();
        let (alice, bob, node) = parties(&clock).await;
        let mut run = Kept::stored(&alice, &bob, node, clock).await;
        Box::pin(faults_leave_the_text(first, &mut run, &[&bob])).await;

        let clock = start();
        let (alice, bob, second, node, _) = two_devices(&clock).await;
        let mut run = Kept::stored(&alice, &bob, node, clock).await;
        Box::pin(faults_leave_the_text(first, &mut run, &[&bob, &second])).await;
    }
}

#[tokio::test]
async fn an_unsent_text_goes_in_the_network_of_its_press_and_at_the_time_of_its_send() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Kept::stored(&alice, &bob, node, clock).await;
    let private = SdkNetworkId::from_proto(network(b"private"));
    let account = bob.account_id();
    let row = alice
        .profile
        .store_unsent(&account, &private, b"to bob", None);
    let row = HistoryRowId::from_core(row.unwrap());
    let inbox = run.messenger.publish_inbox(&private, &roles()).await;
    run.inbox = inbox.unwrap();
    run.pass(std::time::Duration::from_hours(24 * 8));
    run.down();

    let report = send_unsent(&mut run, row).await.unwrap();

    let address = SessionRecordAddress::of(&bob.remote()).unwrap();
    let kept = alice.profile.pending_copies(&address).unwrap();
    let now = alice.profile.outbox_now().unwrap();
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0].network(), b"private");
    assert_eq!(kept[0].enqueued_at(), now, "not the time of the press");
    let page = alice.profile.history_page(&account, None, 1).unwrap();
    assert_eq!(page.messages()[0].time_ms() / 1000, now);
    run.up();
    run.network = private;
    assert_eq!(run.resend().await.unwrap().sent(), 1, "it is not expired");
    assert_eq!(run.state(&report.copies()[0].id), Some(DeliveryState::Sent));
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

#[tokio::test]
async fn an_unsent_text_changes_no_order() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Kept::stored(&alice, &bob, node, clock).await;
    let other = OtherHandle::of(&alice, &bob);
    let beside = std::rc::Rc::new(std::cell::Cell::new(None));
    let hook = test_hook::set({
        let (beside, network, account) = (beside.clone(), run.network.clone(), bob.account_id());
        move || {
            let row = other
                .profile
                .store_unsent(&account, &network, b"beside it", None);
            beside.set(Some(HistoryRowId::from_core(row.unwrap())));
        }
    });
    run.send(b"the running send").await.unwrap();
    drop(hook);
    let beside = beside.get().unwrap();
    let last = stored(&run, b"last");

    send_unsent(&mut run, beside).await.unwrap();
    send_unsent(&mut run, last).await.unwrap();

    let arrived = arrived(&run, &bob);
    assert_eq!(arrived, ["the running send", "beside it", "last"]);
    assert_eq!(unsent_rows(&alice), []);
    assert_eq!(texts_of(&alice, &bob).len(), 3);
    for sent in [beside, last] {
        let again = send_unsent(&mut run, sent).await;
        assert_eq!(again.unwrap_err(), UnsentRefused::NotThere.into());
    }
}

#[tokio::test]
async fn a_text_of_no_unsent_row_is_sent_beside_the_unsent_texts_and_ends_none() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Kept::stored(&alice, &bob, node, clock).await;
    stored(&run, b"waits");
    let unsent = unsent_rows(&alice);

    let sent = run.send(b"to bob").await.unwrap();

    assert!(matches!(sent.devices(), [(_, Delivery::Intro)]), "{sent:?}");
    assert_eq!(unsent_rows(&alice), unsent);
}
