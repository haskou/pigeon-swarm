// SPDX-License-Identifier: AGPL-3.0-only
//! The parts of a send and of a page that need no account: where each row of
//! a page sits, the one send at a time and the state kept between ticks.

use std::collections::HashMap;

use std::cell::RefCell;
use std::collections::HashSet;
use std::rc::Rc;
use std::time::Duration;

use tokio::sync::Mutex;
use tokio::task::{LocalSet, spawn_local};

use super::{
    end_for_send, end_of_slice, keep_or_forget_end, mark_due, one_send, page_size, places,
    resend_done, resend_keys, row_of_send, stored_row, unsent,
};
use crate::backend::chat::session::{SendTrack, Shared, SharedState};
use crate::backend::settings::{LIMITS, LibrarySettings, parse};
use crate::model::settings::Settings;
use crate::port::chat::{
    AccountKey, Delivery, Direction, HistoryPosition, HistorySlice, Line, MessageText,
    NotDeliveredWhy, SendFault, SendRef,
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
fn a_send_this_device_stored_is_never_answered_as_not_sent() {
    // No device took a copy, but the history holds the message: it is a
    // stored message that was not delivered, whatever a later read says.
    assert_eq!(unsent(true), None);
    // Nothing was stored and no copy exists: nothing went out either.
    assert_eq!(unsent(false), Some(SendFault::NotSent));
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

#[test]
fn a_send_this_device_did_not_store_names_no_row_even_from_an_old_end() {
    // The end kept for the contact is older than the row of the send before
    // (its page read after the send failed): row 4 is the earlier send's.
    let after = HistorySlice {
        lines: vec![line(3, Direction::Received), line(4, Direction::Sent)],
        reset: false,
    };
    // A copy went out but the history kept nothing: the row of the earlier
    // send is never handed to this one.
    assert_eq!(row_of_send(false, Some(3), Some(&after)), None);
    // A send that stored its row: the newest own row from the end on.
    assert_eq!(
        row_of_send(true, Some(3), Some(&after)),
        Some(HistoryPosition::new(4))
    );
}

#[test]
fn a_failed_read_after_a_send_forgets_the_end_kept_for_the_contact() {
    let ada = AccountKey::new([1; 32]);
    let bo = AccountKey::new([2; 32]);
    let mut ends = HashMap::from([(ada, 3), (bo, 7)]);
    let after = HistorySlice {
        lines: vec![line(3, Direction::Received), line(4, Direction::Sent)],
        reset: false,
    };
    // A read that answered keeps the end of its page.
    keep_or_forget_end(&mut ends, ada, Some(&after));
    assert_eq!(end_for_send(&ends, ada), Some(5));
    // A read that failed: the end of the next send to the contact is read
    // anew, never taken from before the send that just went.
    keep_or_forget_end(&mut ends, ada, None);
    assert_eq!(end_for_send(&ends, ada), None);
    assert_eq!(end_for_send(&ends, bo), Some(7));
}

#[test]
fn a_contact_is_due_for_a_resend_from_the_try_of_a_send_until_a_resend_went() {
    let ada = AccountKey::new([1; 32]);
    let mut due = HashSet::new();
    // Marked before the send is tried: a send that fails still has the
    // copies an earlier run queued sent again on the next tick.
    mark_due(&mut due, ada);
    assert_eq!(resend_keys(&std::collections::HashMap::new(), &due), [ada]);
    // A resend that failed keeps it due; one that went clears it.
    resend_done(&mut due, ada, false);
    assert!(due.contains(&ada));
    resend_done(&mut due, ada, true);
    assert!(due.is_empty());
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

/// A send of this run to `byte`, now `folded`.
fn track(byte: u8, folded: Delivery) -> SendTrack {
    SendTrack {
        account: AccountKey::new([byte; 32]),
        copies: Vec::new(),
        folded,
        settled: false,
    }
}

#[test]
fn the_tick_resends_every_contact_with_a_copy_no_node_took() {
    let ada = AccountKey::new([1; 32]);
    let bo = AccountKey::new([2; 32]);
    let cy = AccountKey::new([3; 32]);
    let sends = std::collections::HashMap::from([
        // A send of this run whose copy no node took yet: it goes again.
        (SendRef::new(0), track(1, Delivery::Waiting)),
        (SendRef::new(1), track(1, Delivery::Waiting)),
        // Final sends need nothing.
        (SendRef::new(2), track(2, Delivery::Sent)),
        (
            SendRef::new(3),
            track(3, Delivery::NotDelivered(NotDeliveredWhy::Expired)),
        ),
    ]);
    assert_eq!(resend_keys(&sends, &HashSet::new()), [ada]);
    // A contact written to in this run may hold copies an earlier run
    // queued, which the outbox of the library keeps and no send of this run
    // follows: the next tick sends them again, as the send did before.
    let due = HashSet::from([cy, bo]);
    assert_eq!(resend_keys(&sends, &due), [ada, bo, cy]);
    assert_eq!(
        resend_keys(&std::collections::HashMap::new(), &HashSet::new()),
        []
    );
}

#[test]
fn the_end_of_a_newest_page_is_the_place_after_its_newest_row() {
    let page = HistorySlice {
        lines: vec![line(4, Direction::Received), line(5, Direction::Sent)],
        reset: false,
    };
    assert_eq!(end_of_slice(&page), 6);
    // An empty history ends at 0.
    assert_eq!(end_of_slice(&HistorySlice::default()), 0);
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

/// The page size the runtime hands to the library when the file has `text`.
fn page_rows_of(text: &str) -> usize {
    let settings = parse(text.as_bytes()).expect("the file is valid");
    let library = LibrarySettings::of(&settings).expect("the library takes it");
    let (events, _read) = tokio::sync::mpsc::unbounded_channel();
    let shared: SharedState = Shared::new(events, library);
    page_size(&shared).rows()
}

#[test]
fn the_page_size_of_the_settings_file_is_the_page_size_of_the_history_calls() {
    assert_eq!(page_rows_of("history_page_size = 20"), 20);
    assert_eq!(page_rows_of("history_page_size = 100"), 100);
    let default = Settings::defaults(&LIMITS).history_page_size();
    assert_eq!(u32::try_from(page_rows_of("")), Ok(default));
}
