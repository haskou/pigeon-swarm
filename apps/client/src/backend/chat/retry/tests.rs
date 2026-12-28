// SPDX-License-Identifier: AGPL-3.0-only
//! The retries on a recording double of the account: when a pass may run, whom
//! it tries, and what keeps a contact due. The same on a real node is in
//! `tests/chat_backend.rs`.

use std::rc::Rc;
use std::time::{Duration, SystemTime};

use pigeon_sdk::error::{SdkError, TransportError};
use pigeon_sdk::{AccountId, HandleError, InboxOutcome};
use tokio::sync::mpsc;
use tokio::time::Instant;

use super::{Due, Resent, is_over, resend_waiting, wait_until};
use crate::backend::chat::account::recording::{Call, INBOX, Recording, account, own};
use crate::backend::chat::inbox::deliver;
use crate::backend::chat::removal::forget;
use crate::backend::chat::session::{ChatSession, Shared, SharedState, key_of};
use crate::backend::chat::talk::one_send;
use crate::backend::chat::tick::PERIOD;
use crate::backend::chat::timing::{LONGEST_WAIT, RECEIVE_WINDOW, SILENT_AFTER};
use crate::backend::chat::trust::trust_found;
use crate::backend::settings::LibrarySettings;
use crate::port::chat::{ChatEvent, Trust};

const MINUTE: Duration = Duration::from_mins(1);

/// Three accounts in the order of their bytes.
fn contacts() -> [AccountId; 3] {
    let mut accounts = [1, 2, 3].map(account);
    accounts.sort_by_key(key_of);
    accounts
}

/// The account of a contact.
fn contact() -> AccountId {
    account(1)
}

/// A runtime whose open account is `double`.
struct Rig {
    double: Recording,
    shared: SharedState<Recording>,
    events: mpsc::UnboundedReceiver<ChatEvent>,
}

impl Rig {
    /// The runtime right after the open; the library lists `to_send`.
    fn new(to_send: &[AccountId]) -> Self {
        let double = Recording::default();
        double.has_to_send(to_send);
        let library = LibrarySettings::defaults().expect("the defaults are taken");
        let (events, told) = mpsc::unbounded_channel();
        let shared = Shared::<Recording>::new(events, library);
        let mut session =
            ChatSession::new(double.clone(), "/ip4/127.0.0.1/tcp/1".to_owned(), own(9));
        session.rid = Some(INBOX);
        shared.borrow_mut().session = Some(session);
        Self {
            double,
            shared,
            events: told,
        }
    }

    /// Runs `count` ticks.
    async fn ticks(&self, count: usize) {
        for _ in 0..count {
            resend_waiting(&self.shared).await;
        }
    }

    /// Changes what is due.
    fn due<T>(&self, change: impl FnOnce(&mut Due) -> T) -> T {
        due_of(&self.shared, change)
    }
}

/// Changes what is due in `shared`.
fn due_of<T>(shared: &SharedState<Recording>, change: impl FnOnce(&mut Due) -> T) -> T {
    let mut state = shared.borrow_mut();
    let session = state.session.as_mut().expect("an open account");
    change(&mut session.due)
}

/// Runs `test` on a runtime of its own. Its clock is paused: time moves only
/// when every task waits.
fn run(test: impl Future<Output = ()>) {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .expect("a runtime for the test")
        .block_on(test);
}

/// The failure of a node that does not answer.
fn silent() -> HandleError {
    HandleError::Sdk(SdkError::Transport(TransportError::TimedOut))
}

/// A report with something left, due again in `wait`.
fn left_for(wait: Duration) -> Resent {
    Resent::Left(Some(SystemTime::now() + wait))
}

#[test]
fn no_resend_runs_before_the_inbox_was_read_to_empty() {
    run(async {
        let rig = Rig::new(&[contact()]);
        let control = || Ok(Some(InboxOutcome::Control));
        rig.double.poll_gives(vec![control(), control(), Ok(None)]);
        rig.ticks(1).await;
        assert_eq!(
            rig.double.calls(),
            [
                Call::ToSend,
                Call::Poll,
                Call::Poll,
                Call::Poll,
                Call::Resend(key_of(&contact())),
            ]
        );
        // It holds for each pass, not only for the first one.
        rig.due(|due| due.mark(contact()));
        rig.double.poll_gives(vec![control(), Err(silent())]);
        rig.ticks(1).await;
        assert_eq!(rig.double.resent().len(), 1);
    });
}

#[test]
fn a_read_that_takes_longer_than_a_window_is_waited_for_and_the_resend_goes_out() {
    run(async {
        let rig = Rig::new(&[contact()]);
        let begun = Instant::now();
        let answer = begun + RECEIVE_WINDOW * 4;
        rig.double.the_next_read_ends_at(answer, false);
        rig.ticks(1).await;
        assert_eq!(Instant::now(), answer);
        let resend = Call::Resend(key_of(&contact()));
        assert_eq!(rig.double.calls(), [Call::ToSend, Call::Poll, resend]);
    });
}

#[test]
fn no_resend_runs_while_the_mailbox_cannot_be_read() {
    run(async {
        let rig = Rig::new(&[contact()]);
        // The read gives nothing, as an empty mailbox does.
        rig.double.fail_the_mailbox(true);
        rig.ticks(3).await;
        assert_eq!(rig.double.resent(), []);
        rig.double.fail_the_mailbox(false);
        rig.ticks(1).await;
        assert_eq!(rig.double.resent(), [key_of(&contact())]);
    });
}

#[test]
fn no_resend_runs_while_the_mailbox_is_silent() {
    run(async {
        // Also while the bar does not show the silence yet.
        for silent in [
            Duration::from_secs(1),
            SILENT_AFTER + Duration::from_millis(1),
        ] {
            let rig = Rig::new(&[contact()]);
            rig.double.silence_the_mailbox();
            tokio::time::sleep(silent).await;
            rig.ticks(3).await;
            assert_eq!(rig.double.resent(), [], "{silent:?}");
            rig.double.fail_the_mailbox(false);
            rig.ticks(1).await;
            assert_eq!(rig.double.resent(), [key_of(&contact())], "{silent:?}");
        }
    });
}

#[test]
fn no_resend_runs_before_a_read_of_the_mailbox_ended() {
    run(async {
        let rig = Rig::new(&[contact()]);
        rig.double.leave_the_mailbox_unread();
        rig.ticks(3).await;
        assert_eq!(rig.double.resent(), []);
        rig.double.fail_the_mailbox(false);
        rig.ticks(1).await;
        assert_eq!(rig.double.resent(), [key_of(&contact())]);
    });
}

#[test]
fn the_trust_in_a_contact_is_read_after_every_resend_one_that_failed_too() {
    run(async {
        for came_to in [
            Resent::Nothing,
            left_for(MINUTE),
            Resent::InboxFirst(None),
            Resent::Later,
            Resent::Refused,
        ] {
            let mut rig = Rig::new(&[contact()]);
            let key = key_of(&contact());
            let held = |rig: &Rig| {
                let state = rig.shared.borrow();
                let session = state.session.as_ref().expect("an open account");
                session.trusts.get(&key).copied()
            };
            // The list the UI shows was read before the keys changed.
            trust_found(&rig.shared, key, Trust::Verified);
            rig.double.trust_is(Trust::KeysChangedVerified);
            rig.double.resend_gives(contact(), &[came_to, came_to]);
            rig.ticks(1).await;
            assert!(!rig.double.resent().is_empty(), "{came_to:?}");
            assert_eq!(held(&rig), Some(Trust::KeysChangedVerified), "{came_to:?}");
            assert_eq!(rig.events.try_recv().ok(), Some(ChatEvent::ContactsChanged));
            // It is told once: the next resend finds the same trust.
            rig.due(|due| due.mark(contact()));
            rig.ticks(1).await;
            assert!(rig.double.resent().len() > 1, "{came_to:?}");
            assert_eq!(rig.events.try_recv().ok(), None, "{came_to:?}");
        }
    });
}

#[test]
fn an_account_with_no_node_lists_reads_and_sends_nothing() {
    run(async {
        let rig = Rig::new(&[contact()]);
        rig.due(|due| due.mark(contact()));
        // What a removed device is opened with. The inbox of the rig stays, so
        // the missing node alone has to hold the pass.
        let node = {
            let mut state = rig.shared.borrow_mut();
            let session = state.session.as_mut().expect("an open account");
            session.node.take()
        };
        rig.ticks(3).await;
        assert_eq!(rig.double.calls(), []);
        // The control: the same account with its node sends.
        rig.shared
            .borrow_mut()
            .session
            .as_mut()
            .expect("an open account")
            .node = node;
        rig.ticks(1).await;
        assert_eq!(rig.double.resent(), [key_of(&contact())]);
    });
}

#[test]
fn with_nothing_to_send_no_tick_reads_the_inbox() {
    run(async {
        let rig = Rig::new(&[]);
        rig.ticks(3).await;
        assert_eq!(rig.double.calls(), [Call::ToSend]);
    });
}

#[test]
fn a_send_during_a_resend_keeps_the_contact_due() {
    run(async {
        // The answer is about the time before the send: neither "nothing is
        // left" nor its wait counts for the new message.
        for answer in [Resent::Nothing, left_for(MINUTE), Resent::Refused] {
            let rig = Rig::new(&[contact()]);
            rig.double.resend_gives(contact(), &[answer]);
            let shared = Rc::clone(&rig.shared);
            rig.double.during_the_next_resend(move || {
                due_of(&shared, |due| due.mark(contact()));
            });
            rig.ticks(1).await;
            assert_eq!(rig.due(|due| due.keys()), [key_of(&contact())]);
            rig.ticks(1).await;
            assert_eq!(rig.double.resent().len(), 2, "{answer:?}");
            // The control: with no send in between the contact is done.
            assert_eq!(rig.due(|due| due.keys()), []);
        }
    });
}

#[test]
fn a_new_send_clears_the_wait_of_an_older_report() {
    run(async {
        let rig = Rig::new(&[contact()]);
        rig.double.resend_gives(contact(), &[left_for(MINUTE)]);
        rig.ticks(3).await;
        assert_eq!(rig.double.resent().len(), 1);
        rig.due(|due| due.mark(contact()));
        rig.ticks(1).await;
        assert_eq!(rig.double.resent().len(), 2);
    });
}

#[test]
fn a_contact_whose_sending_is_paused_is_not_looked_up_on_every_tick() {
    run(async {
        // The report of a paused contact: something is left, and it is due now.
        let paused = left_for(Duration::ZERO);
        let rig = Rig::new(&[contact()]);
        rig.double.resend_gives(contact(), &[paused, paused]);
        rig.ticks(5).await;
        assert_eq!(rig.double.resent().len(), 1);
        // The person verified it.
        rig.due(|due| due.lift(key_of(&contact())));
        rig.ticks(5).await;
        assert_eq!(rig.double.resent().len(), 2);
        // Nothing is made due by it: a contact with nothing to send stays out.
        rig.due(|due| due.lift(key_of(&account(2))));
        assert_eq!(rig.due(|due| due.keys()), [key_of(&contact())]);
    });
}

#[test]
fn the_next_try_follows_the_report_and_comes_after_the_longest_wait_at_the_latest() {
    let now = SystemTime::now();
    assert_eq!(wait_until(Some(now + MINUTE), now), now + MINUTE);
    for next in [None, Some(now), Some(now - MINUTE), Some(now + MINUTE * 60)] {
        assert_eq!(wait_until(next, now), now + LONGEST_WAIT, "{next:?}");
    }
}

#[test]
fn a_received_message_makes_its_contact_due() {
    run(async {
        let rig = Rig::new(&[]);
        rig.ticks(2).await;
        // The library queued the confirmation of a message. Its list is read
        // again only when a message was read.
        rig.double.has_to_send(&[contact()]);
        rig.ticks(2).await;
        assert_eq!(rig.double.count(&Call::ToSend), 1);
        assert_eq!(rig.double.resent(), []);
        deliver(&rig.shared, &rig.double, INBOX, InboxOutcome::Control).await;
        rig.ticks(1).await;
        assert_eq!(rig.double.resent(), [key_of(&contact())]);

        // A contact that waits is tried at once when the message names it.
        rig.due(|due| due.mark(contact()));
        rig.double.resend_gives(contact(), &[left_for(MINUTE)]);
        rig.ticks(3).await;
        assert_eq!(rig.double.resent().len(), 2);
        rig.due(|due| due.heard(Some(contact())));
        rig.ticks(1).await;
        assert_eq!(rig.double.resent().len(), 3);
    });
}

#[test]
fn a_tick_tries_no_more_contacts_than_the_limit_in_account_order() {
    run(async {
        let [first, second, third] = contacts();
        let rig = Rig::new(&[third, first, second]);
        // None of them is ever done, so the walk comes round again.
        for contact in [first, second, third] {
            rig.double.resend_gives(contact, &[Resent::Later; 3]);
        }
        let order = [first, second, third, first, second].map(|one| key_of(&one));
        for tried in 1..=order.len() {
            rig.ticks(1).await;
            assert_eq!(rig.double.resent(), order[..tried]);
        }
    });
}

#[test]
fn an_unreachable_own_node_ends_the_walk_of_the_tick() {
    run(async {
        let [first, second, _] = contacts();
        let rig = Rig::new(&[first, second]);
        rig.double.resend_gives(first, &[Resent::Later]);
        rig.ticks(1).await;
        assert_eq!(rig.double.resent(), [key_of(&first)]);
        assert_eq!(rig.due(|due| due.keys()).len(), 2);
    });
}

#[test]
fn a_contact_at_its_kept_nodes_and_one_at_the_own_node_do_not_hold_each_other_up() {
    run(async {
        // One of the two is reached at the nodes kept with it and the other at
        // the own node; whichever node is silent, and whoever comes first.
        let [first, second, _] = contacts();
        for (silent, reached) in [(first, second), (second, first)] {
            let rig = Rig::new(&[first, second]);
            rig.double.resend_gives(silent, &[Resent::Later; 3]);
            rig.ticks(2).await;
            assert_eq!(rig.due(|due| due.keys()), [key_of(&silent)]);
            assert!(rig.double.resent().contains(&key_of(&reached)));
            // The silent one stays due and gets its turn at each tick.
            rig.ticks(3).await;
            assert_eq!(rig.double.resent().len(), 5);
            assert_eq!(rig.due(|due| due.keys()), []);
        }
    });
}

#[test]
fn a_clock_set_back_does_not_hold_a_contact() {
    let now = SystemTime::now();
    let end = Some(now + LONGEST_WAIT);
    assert!(!is_over(end, now));
    assert!(!is_over(end, now + LONGEST_WAIT - Duration::from_secs(1)));
    assert!(is_over(end, now + LONGEST_WAIT));
    assert!(is_over(end, now - Duration::from_secs(1)));
    assert!(is_over(end, now - MINUTE * 60 * 24));
    assert!(is_over(None, now));
}

#[test]
fn an_error_of_a_resend_keeps_the_contact_due() {
    run(async {
        for error in [Resent::Later, Resent::Refused] {
            let rig = Rig::new(&[contact()]);
            rig.double.resend_gives(contact(), &[error]);
            rig.ticks(1).await;
            assert_eq!(rig.due(|due| due.keys()), [key_of(&contact())]);
        }
        // An account that is no contact any more has nothing to be sent.
        let rig = Rig::new(&[contact()]);
        rig.double.resend_gives(contact(), &[Resent::Gone]);
        rig.ticks(1).await;
        assert_eq!(rig.due(|due| due.keys()), []);
    });
}

#[test]
fn a_changed_list_is_read_again_from_its_first_page() {
    run(async {
        let mut all = contacts().map(|one| key_of(&one));
        all.sort_unstable();
        let rig = Rig::new(&contacts());
        rig.double.change_the_list(1);
        // It stays unread, so the tick does nothing but the list and one try.
        rig.double.fail_the_mailbox(true);
        rig.ticks(1).await;
        assert_eq!(rig.due(|due| due.keys()), all);
        // First page, a change on the second, then all three.
        assert_eq!(rig.double.count(&Call::ToSend), 5);
    });
}

#[test]
fn a_list_that_changes_on_every_read_is_read_four_times_and_left_for_the_next_tick() {
    run(async {
        let mut all = contacts().map(|one| key_of(&one));
        all.sort_unstable();
        let rig = Rig::new(&contacts());
        rig.double.change_the_list(usize::MAX);
        rig.ticks(1).await;
        assert_eq!(rig.due(|due| due.keys()), []);
        // The first read and three new starts, each of a first page and of a
        // second one that finds the change.
        assert_eq!(rig.double.count(&Call::ToSend), 4 * 2);
        rig.double.change_the_list(0);
        rig.double.fail_the_mailbox(true);
        rig.ticks(1).await;
        assert_eq!(rig.due(|due| due.keys()), all);
    });
}

#[test]
fn a_copy_of_the_second_device_stays_due_until_it_goes_out() {
    // A contact with two devices. A node took the copy of the first one; the
    // node of the second answers after five minutes.
    let opened = SystemTime::now();
    let second_answers = opened + MINUTE * 5;
    let mut due = Due::default();
    due.mark(contact());
    let key = key_of(&contact());
    let (mut retries, mut now) = (0, opened);
    while due.keys() == [key] {
        now += Duration::from_secs(10);
        assert!(now < opened + MINUTE * 10, "it never went out");
        let Some(next) = due.next(now) else {
            continue;
        };
        let picked = due.pick(next).expect("it is due");
        retries += 1;
        // The library waits a minute after each try of the second copy.
        let resent = if now < second_answers {
            Resent::Left(Some(now + MINUTE))
        } else {
            Resent::Nothing
        };
        due.settle(&picked, resent, now);
        // No tick within the minute tries it again.
        let soon = due.next(now + MINUTE / 2);
        assert_eq!(soon, None);
    }
    assert_eq!(retries, 6);
    assert!(now >= second_answers);
}

#[test]
fn copies_that_wait_for_the_inbox_are_tried_once_more_right_after_it_was_read() {
    run(async {
        let rig = Rig::new(&[contact()]);
        let first = Resent::InboxFirst(None);
        rig.double
            .resend_gives(contact(), &[first, Resent::Nothing]);
        rig.ticks(1).await;
        let resend = Call::Resend(key_of(&contact()));
        let both = [Call::ToSend, Call::Poll, resend.clone(), Call::Poll, resend];
        assert_eq!(rig.double.calls(), both);
        assert_eq!(rig.due(|due| due.keys()), []);
    });
}

#[test]
fn copies_that_still_wait_after_the_second_try_get_the_longest_wait() {
    run(async {
        // A mailbox that holds something new at each resend: the read before it
        // finds it empty, and the library finds a blob.
        let rig = Rig::new(&[contact()]);
        rig.double
            .resend_gives(contact(), &[Resent::InboxFirst(None); 9]);
        rig.ticks(5).await;
        assert_eq!(rig.double.resent().len(), 2);
        assert_eq!(rig.due(|due| due.keys()), [key_of(&contact())]);
        let now = SystemTime::now();
        assert_eq!(rig.due(|due| due.next(now)), None);
        let later = now + LONGEST_WAIT;
        assert_eq!(rig.due(|due| due.next(later)), Some(key_of(&contact())));

        // The same when the inbox cannot be read before the second try.
        let rig = Rig::new(&[contact()]);
        rig.double
            .resend_gives(contact(), &[Resent::InboxFirst(None); 9]);
        rig.double.poll_gives(vec![Ok(None), Err(silent())]);
        rig.ticks(5).await;
        assert_eq!(rig.double.resent().len(), 1);
    });
}

#[test]
fn an_inbox_that_never_runs_empty_ends_the_pass_and_nothing_is_sent() {
    run(async {
        let rig = Rig::new(&[contact()]);
        rig.double.flood(Duration::from_secs(1));
        let begun = Instant::now();
        rig.ticks(1).await;
        assert_eq!(begun.elapsed(), PERIOD);
        assert_eq!(rig.double.resent(), []);
        assert_eq!(rig.due(|due| due.keys()), [key_of(&contact())]);
    });
}

#[test]
fn a_resend_that_waited_behind_a_deletion_asks_nothing() {
    run(async {
        let [kept, other, _] = contacts();
        for (deleted, tried) in [
            (kept, vec![]),
            // The control: the deletion of another contact stops nothing.
            (other, vec![key_of(&kept)]),
        ] {
            let rig = Rig::new(&[]);
            rig.due(|due| {
                due.listed = true;
                due.mark(kept);
            });
            let gate = {
                let state = rig.shared.borrow();
                let session = state.session.as_ref().expect("an open account");
                Rc::clone(&session.loop_gate)
            };
            // The deletion has its turn, and the pass waits behind it.
            let held = gate.lock().await;
            let deletion = async {
                tokio::task::yield_now().await;
                if let Some(session) = rig.shared.borrow_mut().session.as_mut() {
                    forget(session, key_of(&deleted));
                }
                drop(held);
            };
            tokio::join!(rig.ticks(1), deletion);
            assert_eq!(rig.double.resent(), tried);
        }
    });
}

#[test]
fn no_retry_runs_while_a_request_is_accepted_or_deleted() {
    run(async {
        let retries = |rig: &Rig| rig.double.count(&Call::Poll) + rig.double.resent().len();
        // The control: beside a step that does not hold the gate, one runs.
        for (gated, during) in [(true, 0), (false, 2)] {
            let rig = Rig::new(&[contact()]);
            let (lock, gate) = {
                let state = rig.shared.borrow();
                let session = state.session.as_ref().expect("an open account");
                (Rc::clone(&session.send_lock), Rc::clone(&session.loop_gate))
            };
            let gate = if gated { gate } else { Rc::default() };
            // An accept and a deletion make their calls in such a step.
            let step = one_send(&lock, &gate, async {
                tokio::time::sleep(Duration::from_secs(1)).await;
                retries(&rig)
            });
            let (seen, ()) = tokio::join!(step, rig.ticks(1));
            assert_eq!(seen, during, "gated: {gated}");
            assert_eq!(retries(&rig), 2, "gated: {gated}");
        }
    });
}

#[test]
fn a_removed_device_ends_every_retry() {
    run(async {
        let removed = || HandleError::Sdk(SdkError::OwnDeviceRemoved);
        // The resend says so, or the read of the inbox before it.
        for by_the_read in [false, true] {
            let rig = Rig::new(&contacts());
            if by_the_read {
                rig.double.poll_gives(vec![Err(removed())]);
            }
            for contact in contacts() {
                rig.double.resend_gives(contact, &[Resent::DeviceRemoved]);
            }
            rig.ticks(1).await;
            let calls = rig.double.calls();
            rig.due(|due| due.heard(Some(contact())));
            rig.ticks(3).await;
            assert_eq!(rig.double.calls(), calls);
        }
    });
}
