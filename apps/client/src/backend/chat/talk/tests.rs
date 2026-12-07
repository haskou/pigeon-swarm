// SPDX-License-Identifier: AGPL-3.0-only
//! The parts of a send and of a page that need no account: where each row of
//! a page sits, and which contacts a message can go to.

use std::collections::HashMap;

use std::cell::RefCell;
use std::rc::Rc;
use std::time::Duration;

use tokio::sync::Mutex;
use tokio::task::{LocalSet, spawn_local};

use super::{card_for_send, one_send, places, stored_row, unsent};
use crate::port::chat::{
    AccountKey, Direction, HistoryPosition, HistorySlice, Line, MessageText, SendFault,
};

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
fn a_message_goes_only_to_a_contact_whose_own_card_is_held() {
    let ada = AccountKey::new([1; 32]);
    let cy = AccountKey::new([3; 32]);
    let cards = HashMap::from([(ada, "the card Ada issued")]);
    assert_eq!(card_for_send(&cards, ada), Ok(&"the card Ada issued"));
    assert_eq!(card_for_send(&cards, cy), Err(SendFault::HeldOnly));
}

#[test]
fn a_send_this_device_stored_is_never_answered_as_not_sent() {
    // No device took a copy, but the history holds the message: it is a
    // stored message that was not delivered, whatever a later read says.
    assert_eq!(unsent(false, true), None);
    // A copy went out: never "not sent".
    assert_eq!(unsent(true, false), None);
    assert_eq!(unsent(true, true), None);
    // Nothing went out and nothing was stored.
    assert_eq!(unsent(false, false), Some(SendFault::NotSent));
}

#[test]
fn the_row_of_a_send_is_unknown_when_a_read_around_it_failed() {
    let after = HistorySlice {
        lines: vec![
            line(2, Direction::Sent),
            line(3, Direction::Received),
            line(4, Direction::Sent),
            line(5, Direction::Received),
        ],
        reset: false,
    };
    // Both reads answered: the newest own row from the old end on.
    assert_eq!(
        stored_row(Some(3), Some(&after)),
        Some(HistoryPosition::new(4))
    );
    // The read before the send failed, or the one after it: no row is
    // guessed, the shell finds it on its next page.
    assert_eq!(stored_row(None, Some(&after)), None);
    assert_eq!(stored_row(Some(3), None), None);
    // No own row from the old end on.
    assert_eq!(stored_row(Some(5), Some(&after)), None);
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

/// A line at `place` written by `direction`.
fn line(place: u64, direction: Direction) -> Line {
    Line {
        at: HistoryPosition::new(place),
        direction,
        time_ms: 0,
        text: MessageText::new(String::new()),
    }
}
