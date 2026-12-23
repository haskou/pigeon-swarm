// SPDX-License-Identifier: AGPL-3.0-only
//! What a send reports (ADR 0021 section 2.6.2, "What a send reports"): a list with no active
//! device is the error of a send and writes nothing, an error means that no copy, kept text or
//! history row of the send was committed, and a send that committed a copy is a report that names
//! it and marks the rest as failed, so that a retry duplicates nothing. The keys, sessions and rows
//! are real; the node is the mesh double.

use std::sync::Arc;

use super::{
    identity_change::marks_a_change_of,
    outbox_resend::texts_of,
    pending_scene::{Kept, parties, start, two_devices},
    revoked_support::revoking_list,
    send_conflict::OtherHandle,
    *,
};
use crate::{
    DeliveryState, DroppedReason, error::SdkError, messenger::Delivery,
    profile::sessions::device_send::test_hook,
};

#[tokio::test]
async fn a_send_to_a_contact_whose_list_has_no_active_device_is_an_error_that_writes_nothing() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Kept::stranger(&alice, &bob, node, clock).await;
    run.serve(revoking_list(&bob, FIRST_VERSION + 1)).await;
    let requests = run.mesh.intro_attempts() + run.mesh.all_put_attempts();

    let refused = run.send(b"to bob").await;

    assert_eq!(refused.unwrap_err(), SdkError::NoActiveDevice);
    assert_eq!(texts_of(&alice, &bob).len(), 0, "no history row");
    let names = alice.profile.database.names_with_prefix("outbox.").unwrap();
    assert!(names.is_empty(), "no copy and no kept text: {names:?}");
    assert_eq!(
        alice.profile.is_correspondent_crypto(&bob.account_id()),
        Ok(false),
        "the account did not become a correspondent"
    );
    assert_eq!(
        run.mesh.intro_attempts() + run.mesh.all_put_attempts(),
        requests,
        "nothing was sent"
    );
    let stored = alice.profile.contact_crypto(&bob.account_id()).unwrap();
    assert!(
        stored.is_some_and(|contact| contact.active_holders().is_empty()),
        "the list the send fetched was stored, with the revocation it taught"
    );
}

#[tokio::test]
async fn a_send_after_the_revocation_of_every_device_learns_it_and_refuses_with_nothing_written() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Kept::looked_up(&alice, &bob, node, clock).await;
    assert_eq!(
        alice
            .profile
            .contact_crypto(&bob.account_id())
            .unwrap()
            .map(|contact| contact.active_holders().len()),
        Some(1),
        "the stored contact still has its device"
    );
    run.serve(revoking_list(&bob, FIRST_VERSION + 1)).await;

    let refused = run.send(b"to bob").await;

    assert_eq!(refused.unwrap_err(), SdkError::NoActiveDevice);
    assert_eq!(
        alice
            .profile
            .contact_crypto(&bob.account_id())
            .unwrap()
            .map(|contact| contact.active_holders().len()),
        Some(0),
        "the fetched list is stored first: the revocation is learned"
    );
    assert_eq!(texts_of(&alice, &bob).len(), 0);
    assert_eq!(
        alice.profile.is_correspondent_crypto(&bob.account_id()),
        Ok(false)
    );
}

#[tokio::test]
async fn the_acceptance_of_a_contact_with_no_active_device_is_the_same_error() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Kept::stranger(&alice, &bob, node, clock).await;
    run.serve(revoking_list(&bob, FIRST_VERSION + 1)).await;

    let refused = run
        .messenger
        .accept(&mut run.inbox, &run.card, &run.network)
        .await;

    assert_eq!(refused.unwrap_err(), SdkError::NoActiveDevice);
    assert_eq!(
        alice.profile.is_correspondent_crypto(&bob.account_id()),
        Ok(false)
    );
    assert_eq!(run.mesh.intro_attempts() + run.mesh.all_put_attempts(), 0);
}

/// Arms the hook of the send path: once the first copy of a send has written its history row,
/// the next commit finds the conversation deleted and the index of the row naming another text.
/// Before that it makes the node serve the bundle of the next device.
fn replace_the_row_after_the_first_copy(
    alice: &Party,
    bob: &Party,
    run: &Kept<'_>,
    second_directory: MemoryDirectory,
) -> crate::hook_slot::Armed<crate::hook_slot::Hook> {
    let other = OtherHandle::of(alice, bob);
    let directory = Arc::clone(&run.directory);
    let account = bob.account_id();
    let mut next_directory = Some(second_directory);
    let mut replaced = false;
    test_hook::set(move || {
        let rows = other.profile.history_page(&account, None, 10).unwrap();
        if rows.messages().is_empty() {
            if let Some(next) = next_directory.take() {
                *directory.lock().unwrap() = next;
            }
        } else if !replaced {
            replaced = true;
            other.profile.delete_history_crypto(&account).unwrap();
            for _ in 0..2 {
                assert_eq!(other.profile.record_sent_text(&account, b"other"), None);
            }
        }
    })
}

#[tokio::test]
async fn a_later_copy_refused_for_a_replaced_row_is_a_report_that_names_the_committed_copy() {
    let clock = start();
    let (alice, bob, _second, node, second_directory) = two_devices(&clock).await;
    let mut run = Kept::stored(&alice, &bob, node, clock).await;
    let _hook = replace_the_row_after_the_first_copy(&alice, &bob, &run, second_directory);

    let sent = run.send(b"to bob").await.unwrap();

    assert!(
        matches!(
            sent.devices(),
            [
                (_, Delivery::Intro),
                (_, Delivery::Failed(SdkError::HistoryWrite(_)))
            ]
        ),
        "{sent:?}"
    );
    assert!(!sent.taken_for_every_device());
    let [committed] = sent.copies() else {
        panic!("exactly the committed copy is named: {sent:?}");
    };
    assert_eq!(committed.device, sent.devices()[0].0);
    // The delete that replaced the row ended the committed copy: its text is gone.
    assert_eq!(
        run.state(&committed.id),
        Some(DeliveryState::Dropped(DroppedReason::HistoryGone))
    );
    assert_eq!(run.mesh.stored_intros().len(), 1, "one copy went out");
    // A resend makes no duplicate: nothing is queued for the failed device.
    let again = run.resend().await.unwrap();
    assert_eq!((again.sent(), again.to_send()), (0, 0));
    assert_eq!(run.mesh.stored_intros().len(), 1);
}

#[tokio::test]
async fn the_devices_after_a_refused_later_copy_are_marked_failed_and_none_is_routed() {
    let clock = start();
    let (alice, bob, second, node, second_directory) = two_devices(&clock).await;
    let mut devices = super::confirmation::alices_devices(&bob);
    devices
        .add(
            second.account.device_id(),
            super::revoked_support::key_of(&second),
        )
        .unwrap();
    devices
        .add(
            pigeon_crypto::device::DeviceId::new(3).unwrap(),
            pigeon_crypto::mothers::device_auth_public_key(),
        )
        .unwrap();
    let mut run = Kept::stored(&alice, &bob, node, clock).await;
    run.serve(super::confirmation::alices_list(
        &bob,
        FIRST_VERSION + 2,
        &devices,
    ))
    .await;
    let _hook = replace_the_row_after_the_first_copy(&alice, &bob, &run, second_directory);

    let sent = run.send(b"to bob").await.unwrap();

    assert!(
        matches!(
            sent.devices(),
            [
                (_, Delivery::Intro),
                (_, Delivery::Failed(SdkError::HistoryWrite(first))),
                (_, Delivery::Failed(SdkError::HistoryWrite(rest))),
            ] if first == rest
        ),
        "{sent:?}"
    );
    assert_eq!(sent.copies().len(), 1);
    assert_eq!(run.mesh.stored_intros().len(), 1);
    let names = alice.profile.database.names_with_prefix("outbox.").unwrap();
    assert_eq!(
        names.len(),
        1,
        "one copy and no row for the others: {names:?}"
    );
}

#[tokio::test]
async fn a_send_whose_every_device_failed_before_a_copy_is_an_error_and_writes_nothing() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Kept::stored(&alice, &bob, node, clock).await;
    // The identity of the contact is marked changed and was never verified: the send goes on
    // with a warning, but a text that cannot be sealed is not kept. The list is fetched, the
    // bundle is not.
    marks_a_change_of(&alice.profile, &bob);
    run.directory_budget
        .store(1, std::sync::atomic::Ordering::SeqCst);

    let refused = run.send(b"to bob").await;

    assert!(
        matches!(refused, Err(SdkError::Transport(_))),
        "the error of the only device: {refused:?}"
    );
    assert_eq!(texts_of(&alice, &bob).len(), 0, "no history row");
    let names = alice.profile.database.names_with_prefix("outbox.").unwrap();
    assert!(names.is_empty(), "no copy and no kept text: {names:?}");
}
