// SPDX-License-Identifier: AGPL-3.0-only
//! The parts of a send and of a page that need no account: where each row of
//! a page sits, the one send at a time and what an error of a resend means.

use std::cell::RefCell;
use std::rc::Rc;
use std::time::{Duration, SystemTime};

use pigeon_sdk::HandleError;
use pigeon_sdk::error::{SdkError, TransportError};
use tokio::sync::Mutex;
use tokio::task::{LocalSet, spawn_local};

use super::{is_of, not_resent, one_send, page_size, places, resent_of, send_in_turn, stored_as};
use crate::backend::chat::account::Account;
use crate::backend::chat::account::recording::{account, own};
use crate::backend::chat::removal::forget;
use crate::backend::chat::removal::tests::Idle;
use crate::backend::chat::retry::Resent;
use crate::backend::chat::session::{ChatSession, Sending, Shared, SharedState};
use crate::backend::settings::{LIMITS, LibrarySettings, parse};
use crate::model::settings::Settings;
use crate::port::chat::{Direction, SendFault};
use crate::port::doubles::chat::{at, key, line, row};

#[test]
fn the_rows_of_a_page_sit_from_the_place_the_page_returns() {
    // A page of 3 rows whose returned cursor is 47: the rows are 47, 48, 49,
    // oldest first, whatever cursor it was asked with.
    assert_eq!(places(Some(47), 3), [47, 48, 49]);
    // The first page of a history: from 0.
    assert_eq!(places(None, 2), [0, 1]);
    assert_eq!(places(None, 0), Vec::<u64>::new());
}

#[test]
fn the_message_of_the_send_that_runs_is_the_own_one_after_the_place_it_began_at() {
    let sending = |after| Sending {
        with: key(1),
        after,
    };
    let own = |place| line(place, Direction::Sent, "ok", 0);
    // An older own message of the same text is another one.
    assert!(!is_of(sending(Some(at(3))), key(1), &own(3)));
    assert!(is_of(sending(Some(at(3))), key(1), &own(4)));
    assert!(is_of(sending(None), key(1), &own(0)));
    // One of the contact, and one of another chat, are not of the send.
    let received = line(4, Direction::Received, "ok", 0);
    assert!(!is_of(sending(Some(at(3))), key(1), &received));
    assert!(!is_of(sending(Some(at(3))), key(2), &own(4)));
}

#[test]
fn a_send_this_device_stored_is_never_answered_as_not_sent() {
    // Whatever a later read says: the history holds the message.
    assert_eq!(stored_as(Some(row(3)), true), Ok(row(3)));
    // Nothing was stored and no copy exists: nothing went out either.
    assert_eq!(stored_as(None, false), Err(SendFault::NotSent));
    // Copies with no stored text: they may have gone out.
    assert_eq!(stored_as(None, true), Err(SendFault::NotSaved));
}

/// What the double of the inbox loop and the send did, in order.
type Log = Rc<RefCell<Vec<&'static str>>>;

/// A double of the inbox loop: each read holds `gate` for `window`, and the
/// next read is asked for at once, as `inbox::run` does.
async fn reading_loop(gate: Rc<Mutex<()>>, log: Log, window: Duration) {
    loop {
        let _held = gate.lock().await;
        log.borrow_mut().push("receive");
        tokio::time::sleep(window).await;
        log.borrow_mut().push("received");
    }
}

#[test]
fn no_read_of_the_inbox_runs_between_a_send_and_the_page_reads_after_it() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("a runtime for the test");
    let log: Log = Rc::default();
    let gate = Rc::new(Mutex::new(()));
    let lock = Rc::new(Mutex::new(()));
    LocalSet::new().block_on(&runtime, async {
        let reader = spawn_local(reading_loop(
            Rc::clone(&gate),
            Rc::clone(&log),
            Duration::from_millis(20),
        ));
        // A read is in flight when the person presses Enter.
        tokio::time::sleep(Duration::from_millis(5)).await;
        for _ in 0..3 {
            one_send(&lock, &gate, async {
                log.borrow_mut().push("send");
                // The send, then the page read after it: each yields to the
                // runtime, as a call of the owner thread does.
                tokio::time::sleep(Duration::from_millis(10)).await;
                log.borrow_mut().push("page");
                tokio::time::sleep(Duration::from_millis(10)).await;
                log.borrow_mut().push("sent");
            })
            .await;
        }
        reader.abort();
    });
    let log = log.borrow();
    let mut in_send = false;
    for (place, step) in log.iter().enumerate() {
        match *step {
            "send" => {
                // It waited for the one read in flight, never for a new one.
                assert_eq!(log.get(place.wrapping_sub(1)), Some(&"received"), "{log:?}");
                in_send = true;
            }
            "sent" => in_send = false,
            "receive" => assert!(!in_send, "a read ran inside a send: {log:?}"),
            _ => {}
        }
    }
    assert_eq!(
        log.iter().filter(|step| **step == "sent").count(),
        3,
        "{log:?}"
    );
    // The loop reads again after each send: it waited at the gate.
    for (place, step) in log.iter().enumerate() {
        if *step == "sent" && place + 1 < log.len() {
            assert_eq!(log.get(place + 1), Some(&"receive"), "{log:?}");
        }
    }
}

#[test]
fn a_send_that_waited_behind_a_deletion_sends_nothing() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("a runtime for the test");
    for (deleted, went) in [
        (key(1), Err(SendFault::Unclassified)),
        // The control: the deletion of another contact stops nothing.
        (key(2), Ok(())),
    ] {
        let shared: SharedState<Idle> = shared_with("");
        let mut session = ChatSession::new(Idle, "/ip4/127.0.0.1/tcp/4003".to_owned(), own(9));
        session.rid = Some(0);
        session.accounts.hold(key(1), account(1));
        session.accounts.hold(key(2), account(2));
        let (lock, gate) = (Rc::clone(&session.send_lock), Rc::clone(&session.loop_gate));
        shared.borrow_mut().session = Some(session);
        let sends = RefCell::new(0);
        let answer = LocalSet::new().block_on(&runtime, async {
            // A send that hangs on its node holds the turn.
            let held = lock.lock().await;
            // The person deletes a contact: the deletion waits.
            let deletion = spawn_local({
                let (shared, lock, gate) = (Rc::clone(&shared), Rc::clone(&lock), gate);
                async move {
                    one_send(&lock, &gate, async {
                        if let Some(session) = shared.borrow_mut().session.as_mut() {
                            forget(session, deleted);
                        }
                    })
                    .await;
                }
            });
            tokio::task::yield_now().await;
            // The send to the contact, still held now, waits behind it.
            let send = send_in_turn(&shared, key(1), async |_| {
                *sends.borrow_mut() += 1;
                Ok(())
            });
            let release = async {
                tokio::task::yield_now().await;
                drop(held);
            };
            let (answer, ()) = tokio::join!(send, release);
            deletion.await.expect("the deletion ended");
            answer
        });
        assert_eq!(answer, went);
        assert_eq!(*sends.borrow(), i32::from(went.is_ok()));
    }
}

#[test]
fn a_report_keeps_the_contact_due_until_nothing_is_left_and_no_copy_waits_for_the_inbox() {
    let later = Some(SystemTime::UNIX_EPOCH + Duration::from_mins(5));
    for next in [None, later] {
        // A copy that waits for the inbox counts before all the rest.
        assert_eq!(resent_of(1, true, next), Resent::InboxFirst(next));
        assert_eq!(resent_of(2, false, next), Resent::InboxFirst(next));
        assert_eq!(resent_of(0, true, next), Resent::Nothing);
        assert_eq!(resent_of(0, false, next), Resent::Left(next));
    }
}

#[test]
fn an_error_of_a_resend_says_whether_the_contact_is_tried_soon_later_or_not_again() {
    for (error, resent) in [
        (
            HandleError::Sdk(SdkError::Transport(TransportError::TimedOut)),
            Resent::Later,
        ),
        (HandleError::Busy, Resent::Later),
        (HandleError::Closed, Resent::Later),
        (HandleError::ReceiverLimit, Resent::Refused),
        (
            HandleError::Sdk(SdkError::OwnDeviceRemoved),
            Resent::DeviceRemoved,
        ),
        (HandleError::Sdk(SdkError::ProfileNotAContact), Resent::Gone),
        (HandleError::Sdk(SdkError::UnknownContact), Resent::Gone),
    ] {
        assert_eq!(not_resent(&error), resent, "{error:?}");
    }
}

/// A runtime that holds no account, with the settings file `text`.
fn shared_with<A: Account>(text: &str) -> SharedState<A> {
    let settings = parse(text.as_bytes()).expect("the file is valid");
    let library = LibrarySettings::of(&settings).expect("the library takes it");
    let (events, _read) = tokio::sync::mpsc::unbounded_channel();
    Shared::new(events, library)
}

/// The page size the runtime hands to the library when the file has `text`.
fn page_rows_of(text: &str) -> usize {
    let shared: SharedState = shared_with(text);
    page_size(&shared).rows()
}

#[test]
fn the_page_size_of_the_settings_file_is_the_page_size_of_the_history_calls() {
    assert_eq!(page_rows_of("history_page_size = 20"), 20);
    assert_eq!(page_rows_of("history_page_size = 99"), 99);
    let default = Settings::defaults(&LIMITS).history_page_size();
    assert_eq!(u32::try_from(page_rows_of("")), Ok(default));
}
