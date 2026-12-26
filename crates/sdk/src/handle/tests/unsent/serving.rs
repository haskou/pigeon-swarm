// SPDX-License-Identifier: AGPL-3.0-only
//! When a request on an unsent text is served: beside every command, whatever it waits for, and
//! without holding up the command or a task that the command waits for.

use std::{future::Future, pin::Pin, time::Duration};

use pigeon_core::outbox::MessageId as CoreMessageId;
use pigeon_crypto::{
    clock::{Timer as _, timeout},
    mothers,
};
use pigeon_platform::timer::TokioTimer;
use pigeon_store::outbox::UnsentOfAccount;
use tokio::sync::mpsc;

use super::{
    super::{
        contact_list::{added, home_with},
        fixture::{Home, card_of, network, no_deletions, roles, start, until, within},
        net::{OpensAtTheEnd, Script},
    },
    a_store, bob_id, home_with_bob, read_through, stored_in, text,
};
use crate::handle::{
    Handle, HandleError, ReceiverId, UnsentText,
    call::Call,
    command::Reply,
    interrupts::{Care, Interrupts},
    lifecycle::lifecycle,
    unsent::{UnsentRequest, UnsentServer, UnsentTextList, requests},
    wire::Slot,
};
use crate::messenger::HistoryRowId;
use crate::test_profile_net::Peer;

/// The answer of a held command in a form that two runs can compare: it holds no drawn id.
type Outcome = Pin<Box<dyn Future<Output = String>>>;

/// One command that waits for a node: how the double holds it, how many calls came to the gate,
/// how the gate opens, and the command.
struct Held {
    what: &'static str,
    hold: fn(&Script),
    waiting: fn(&Script) -> usize,
    open: fn(&Script),
    call: fn(&Handle, ReceiverId) -> Outcome,
}

/// What a command answered, without the ids it drew.
fn outcome<T>(answer: Result<T, HandleError>, say: impl FnOnce(T) -> String) -> String {
    match answer {
        Ok(answer) => say(answer),
        Err(error) => format!("{error:?}"),
    }
}

const HELD: [Held; 5] = [
    Held {
        what: "confirm",
        hold: Script::hold_directory,
        waiting: |script| Script::count(&script.directory_connects),
        open: |script| script.directory_gate.open(),
        call: |handle, _| {
            let confirm =
                handle.confirm_senders(&crate::NetworkId::public(), &card_of(bob_id().as_crypto()));
            Box::pin(async move { outcome(confirm.await, |account| format!("{account:?}")) })
        },
    },
    Held {
        what: "send",
        hold: Script::hold_directory,
        waiting: |script| Script::count(&script.directory_connects),
        open: |script| script.directory_gate.open(),
        call: |handle, receiver| {
            let card = card_of(bob_id().as_crypto());
            let send = handle.send(receiver, &card, &network(b"public"), text("sent"));
            Box::pin(async move { outcome(send.await, |report| format!("{:?}", report.devices())) })
        },
    },
    Held {
        what: "resend",
        hold: Script::hold_directory,
        waiting: |script| Script::count(&script.directory_connects),
        open: |script| script.directory_gate.open(),
        call: |handle, receiver| {
            let card = card_of(bob_id().as_crypto());
            let resend = handle.resend_queued(receiver, &bob_id(), &card, &network(b"public"));
            Box::pin(async move {
                outcome(resend.await, |report| {
                    format!("{} {}", report.to_send(), report.awaiting_ack())
                })
            })
        },
    },
    Held {
        what: "poll",
        hold: Script::hold_fetches,
        waiting: |script| Script::count(&script.fetches),
        open: |script| script.fetch_gate.open(),
        call: |handle, receiver| {
            let poll = handle.poll(receiver);
            Box::pin(async move { outcome(poll.await, |opened| opened.is_some().to_string()) })
        },
    },
    Held {
        what: "publish_inbox",
        hold: Script::hold_connects,
        waiting: |script| Script::count(&script.own_connects),
        open: |script| script.connect_gate.open(),
        call: |handle, _| {
            let publish = handle.publish_inbox(&network(b"private"), &roles());
            Box::pin(async move { outcome(publish.await, |_| "a receiver".to_owned()) })
        },
    },
];

/// A home that holds Bob as an accepted contact with one copy that no node took.
fn home_with_a_queued_copy() -> Home {
    home_with(|profile| {
        let bob = added(profile, mothers::provisioning_b());
        let contact = profile.contact_crypto(&bob.account_id()).unwrap().unwrap();
        let now = profile.outbox_now().unwrap();
        let copy = CoreMessageId::from_bytes([3; 16]);
        profile.plant_queued_copy_for_tests(&contact.active_holders()[0], copy, now);
    })
}

/// Runs `held` to its end, with a store and a deletion made while it waits when `stores`.
async fn run(held: &Held, stores: bool) -> String {
    let (home, script) = (home_with_a_queued_copy(), Script::new());
    let handle = start(&home, &script).await;
    let receiver = handle
        .publish_inbox(&network(b"public"), &roles())
        .await
        .unwrap();
    let before = (held.waiting)(&script);
    (held.hold)(&script);
    let mut command = (held.call)(&handle, receiver);
    until(|| (held.waiting)(&script) == before + 1).await;

    if stores {
        let public = network(b"public");
        let kept = handle.store_unsent(&bob_id(), &public, text("kept"), None);
        let kept = kept.await.unwrap().history_row();
        let gone = handle.store_unsent(&bob_id(), &public, text("gone"), None);
        let gone = gone.await.unwrap().history_row();
        handle.delete_unsent(gone).await.unwrap();

        let still_runs = std::future::poll_fn(|context| {
            std::task::Poll::Ready(command.as_mut().poll(context).is_pending())
        });
        assert!(still_runs.await, "{}: the command waits on", held.what);
        assert_eq!((held.waiting)(&script), before + 1, "{}", held.what);
        (held.open)(&script);
        let answer = command.await;
        let read = read_through(&handle).await;
        assert_eq!(read, [(kept, "kept".to_owned())], "{}", held.what);
        answer
    } else {
        (held.open)(&script);
        command.await
    }
}

#[tokio::test]
async fn a_text_that_is_read_has_the_id_the_time_and_the_bytes_of_its_row() {
    Box::pin(within(async {
        let home = home_with_bob();
        let handle = start(&home, &Script::new()).await;
        let public = network(b"public");
        let stored = handle.store_unsent(&bob_id(), &public, text("kept"), None);
        let row = stored.await.unwrap().history_row();

        let mut read = handle.unsent_texts(&bob_id()).await.unwrap().into_texts();

        handle.close().await.unwrap();
        let profile = home.reopened().await;
        let kept = profile.unsent_texts(bob_id().as_crypto()).unwrap().texts;
        assert_eq!((read.len(), kept.len()), (1, 1));
        let read = read.remove(0);
        assert_eq!(read.history_row(), row);
        assert_eq!(read.time_ms(), kept[0].time_ms());
        assert_eq!(*read.into_text(), b"kept");
    }))
    .await;
}

#[tokio::test]
async fn an_account_whose_contact_does_not_read_back_is_counted_beside_the_sound_one() {
    within(async {
        let home = home_with(|profile| {
            for seed in [mothers::provisioning_b(), mothers::provisioning_c()] {
                let account = added(profile, seed).account_id();
                let public = network(b"public");
                profile
                    .store_unsent(&account, &public, b"kept", None)
                    .unwrap();
            }
            let carol = Peer::new(mothers::provisioning_c()).account_id();
            profile.damage_contact_record_for_tests(&carol);
        });
        let handle = start(&home, &Script::new()).await;

        let accounts = handle.accounts_with_unsent().await.unwrap();

        assert_eq!(accounts.accounts(), [bob_id()]);
        assert_eq!(accounts.unreadable(), 1);
    })
    .await;
}

#[test]
fn a_list_of_texts_says_how_many_rows_the_store_could_not_read() {
    let read = UnsentOfAccount {
        texts: Vec::new(),
        unreadable: 2,
    };

    assert_eq!(UnsentTextList::of(read).unreadable(), 2);
}

#[tokio::test]
async fn a_text_is_stored_while_a_command_waits_for_a_silent_node() {
    for held in &HELD {
        let alone = Box::pin(within(run(held, false))).await;
        let beside = Box::pin(within(run(held, true))).await;

        assert_eq!(beside, alone, "{}", held.what);
    }
}

/// The clock of this test moves only when every task waits for it, so an answer that comes before
/// a timer of one millisecond came with the clock not moved, whatever the care of the command.
#[tokio::test(start_paused = true)]
async fn a_store_beside_a_waiting_operation_is_answered_with_the_clock_not_moved() {
    /// How long the node says nothing, below the patience of [`within`].
    const SILENCE: Duration = Duration::from_secs(5);
    for care in [Care::Whole, Care::Interruptible] {
        let home = home_with_bob();
        let profile = home.open_here().unwrap();
        let (_shared, shutdown, _end) = lifecycle();
        let (ask, asked) = requests();
        let unsent = UnsentServer::new(asked, &profile);
        let mut interrupts = Interrupts::new(shutdown, no_deletions(&profile), unsent);
        let (mut reply, _caller) = Reply::<()>::channel();
        let (request, answer) = a_store("kept");
        ask.try_send(request).ok().unwrap();

        let operation = interrupts.drive(care, &mut reply, TokioTimer.sleep(SILENCE));
        let answered = timeout(&TokioTimer, Duration::from_millis(1), answer);
        let (ended, stored) = within(async { tokio::join!(operation, answered) }).await;

        let stored = stored.expect("the store waited for the clock").unwrap();
        assert!(stored.into_inner().is_ok(), "{care:?}");
        assert_eq!(ended, Some(()), "{care:?}: the operation ran to its end");
        assert_eq!(stored_in(&profile).len(), 1, "{care:?}");
    }
}

/// A caller that always has the next request ready does not hold up a command that waits for a
/// task of the owner runtime.
#[tokio::test]
async fn an_operation_ends_after_at_most_three_requests_of_a_channel_that_is_never_empty() {
    const WAITING: usize = 64;
    const MOST_SERVED: usize = 3;
    let home = home_with_bob();
    let profile = home.open_here().unwrap();
    let (_shared, shutdown, _end) = lifecycle();
    let (ask, asked) = mpsc::channel(WAITING);
    let unsent = UnsentServer::new(asked, &profile);
    let mut interrupts = Interrupts::new(shutdown, no_deletions(&profile), unsent);
    let mut answers = Vec::new();
    for _ in 0..WAITING {
        let (reply, answer) = Reply::channel();
        let row = Slot::new(HistoryRowId::from_bytes([1; 16]));
        ask.try_send(UnsentRequest::Delete { row, reply })
            .ok()
            .unwrap();
        answers.push(answer);
    }
    let task = tokio::spawn(async {});
    let (mut reply, _caller) = Reply::<()>::channel();

    let ended = interrupts.drive(Care::Whole, &mut reply, task).await;

    assert!(ended.is_some());
    let served = answers
        .iter_mut()
        .filter_map(|answer| answer.try_recv().ok())
        .count();
    assert!((1..=MOST_SERVED).contains(&served), "{served} were served");
}

#[tokio::test]
async fn a_second_request_while_one_waits_is_busy_and_the_first_is_answered() {
    let home = home_with_bob();
    let profile = home.open_here().unwrap();
    let (ask, asked) = requests();
    let (first, answer) = a_store("first");
    let (second, _) = a_store("second");
    let (_, unread) = Reply::<UnsentText>::channel();
    let (_, unread_too) = Reply::<UnsentText>::channel();
    ask.try_send(first).ok().unwrap();

    let refused = Call::queue(&ask, second, unread, None).await;
    assert!(matches!(refused, Err(HandleError::Busy)), "{refused:?}");

    let mut unsent = UnsentServer::new(asked, &profile);
    unsent.serve_the_last().await;
    assert!(answer.await.unwrap().into_inner().is_ok());
    let (third, _) = a_store("third");
    let refused = Call::queue(&ask, third, unread_too, None).await;
    assert!(matches!(refused, Err(HandleError::Closed)), "{refused:?}");
    assert_eq!(stored_in(&profile).len(), 1);
}

#[tokio::test]
async fn a_text_stored_beside_a_held_send_is_there_after_the_close() {
    within(async {
        let (home, script) = (home_with_bob(), Script::new());
        let handle = start(&home, &script).await;
        let public = network(b"public");
        let receiver = handle.publish_inbox(&public, &roles()).await.unwrap();
        let before = Script::count(&script.directory_connects);
        script.hold_directory();
        let _open = OpensAtTheEnd(&script.directory_gate);
        let card = card_of(bob_id().as_crypto());
        let _send = handle.send(receiver, &card, &public, text("sent"));
        until(|| Script::count(&script.directory_connects) == before + 1).await;

        let stored = handle.store_unsent(&bob_id(), &public, text("kept"), None);
        let row = stored.await.unwrap().history_row();
        handle.close().await.unwrap();

        let profile = home.reopened().await;
        assert_eq!(stored_in(&profile), [(row, "kept".to_owned())]);
    })
    .await;
}
