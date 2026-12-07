// SPDX-License-Identifier: AGPL-3.0-only
//! The read of the inbox under its gate, on doubles of the calls of the
//! library: a stored message of the chat the screen shows has the newest page
//! of its sender read before the gate is let go, so that page comes with its
//! event and no read or send is queued between; a page that could not be read
//! leaves the event bare. Which message gets a page is [`page_for`].

use std::cell::RefCell;
use std::rc::Rc;
use std::time::Duration;

use tokio::sync::Mutex;
use tokio::task::{LocalSet, spawn_local};

use super::{page_for, read_under_gate};
use crate::backend::chat::session::Held;
use crate::port::chat::{
    AccountKey, Direction, HistoryFault, HistoryPosition, HistorySlice, Line, MessageText,
};

/// The calls in the order they ran.
type Log = Rc<RefCell<Vec<&'static str>>>;

/// Ada, the sender of every stored message here.
const ADA: AccountKey = AccountKey::new([1; 32]);

/// Bruno, another contact.
const BRUNO: AccountKey = AccountKey::new([2; 32]);

/// The own account.
const OWN: AccountKey = AccountKey::new([9; 32]);

/// The newest page of Ada after her message "hola" at place 4.
fn newest() -> HistorySlice {
    HistorySlice {
        lines: vec![Line {
            at: HistoryPosition::new(4),
            direction: Direction::Received,
            time_ms: 0,
            text: MessageText::new("hola".to_owned()),
        }],
        reset: false,
    }
}

/// A runtime of one thread for a test.
fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("a runtime for the test")
}

/// One read under `gate` that brings a stored message of Ada, whose page
/// read answers `page`; each call yields, as a call of the owner thread does.
async fn one_read(
    gate: &Mutex<()>,
    log: &Log,
    page: Result<HistorySlice, HistoryFault>,
) -> Option<HistorySlice> {
    let (read, newest) = read_under_gate(
        gate,
        async {
            log.borrow_mut().push("receive");
            tokio::time::sleep(Duration::from_millis(10)).await;
            log.borrow_mut().push("received");
            Some(ADA)
        },
        |read: &Option<AccountKey>| *read,
        |from| async move {
            assert_eq!(from, ADA);
            // The call is queued on the owner thread: the runtime runs
            // whatever else is ready first.
            tokio::task::yield_now().await;
            log.borrow_mut().push("page");
            tokio::time::sleep(Duration::from_millis(10)).await;
            log.borrow_mut().push("paged");
            page
        },
    )
    .await;
    assert_eq!(read, Some(ADA));
    newest
}

#[test]
fn a_stored_message_comes_with_the_newest_page_of_its_sender() {
    let gate = Mutex::new(());
    let log: Log = Rc::default();
    let page = LocalSet::new().block_on(&runtime(), one_read(&gate, &log, Ok(newest())));
    assert_eq!(page, Some(newest()));
    assert_eq!(*log.borrow(), ["receive", "received", "page", "paged"]);
}

#[test]
fn a_page_that_could_not_be_read_leaves_the_event_without_a_page() {
    let gate = Mutex::new(());
    let log: Log = Rc::default();
    let page = LocalSet::new().block_on(
        &runtime(),
        one_read(&gate, &log, Err(HistoryFault::Unclassified)),
    );
    assert_eq!(page, None);
}

#[test]
fn a_read_that_brings_no_stored_message_reads_no_page() {
    let gate = Mutex::new(());
    let log: Log = Rc::default();
    let (read, page) = LocalSet::new().block_on(
        &runtime(),
        read_under_gate(
            &gate,
            async { None::<AccountKey> },
            |read: &Option<AccountKey>| *read,
            |_| async {
                log.borrow_mut().push("page");
                Ok(newest())
            },
        ),
    );
    assert_eq!((read, page), (None, None));
    assert!(log.borrow().is_empty());
}

/// Reads in a loop, each read a stored message of Ada whose page read
/// answers `page`, while three sends wait their turn at the gate; the calls
/// in the order they ran.
fn reads_and_sends(page: &Result<HistorySlice, HistoryFault>) -> Vec<&'static str> {
    let gate = Rc::new(Mutex::new(()));
    let log: Log = Rc::default();
    LocalSet::new().block_on(&runtime(), async {
        let reader = spawn_local({
            let (gate, log, page) = (Rc::clone(&gate), Rc::clone(&log), page.clone());
            async move {
                loop {
                    one_read(&gate, &log, page.clone()).await;
                }
            }
        });
        // A send waits at the gate while the first read runs.
        tokio::time::sleep(Duration::from_millis(5)).await;
        for _ in 0..3 {
            let _held = gate.lock().await;
            log.borrow_mut().push("send");
            tokio::time::sleep(Duration::from_millis(5)).await;
            log.borrow_mut().push("sent");
        }
        reader.abort();
    });
    log.take()
}

/// Checks `log`: each read is followed by its page read, nothing queued
/// first; the send that waited runs right after the first page read, so the
/// gate was held through it and let go at its end; every send ran.
fn assert_page_read_under_the_gate(log: &[&'static str]) {
    for (place, step) in log.iter().enumerate() {
        if *step == "received" {
            assert_eq!(log.get(place + 1), Some(&"page"), "{log:?}");
        }
    }
    let paged = log.iter().position(|step| *step == "paged");
    assert_eq!(
        paged.and_then(|place| log.get(place + 1)),
        Some(&"send"),
        "{log:?}"
    );
    assert_eq!(log.iter().filter(|step| **step == "sent").count(), 3);
}

#[test]
fn no_read_or_send_runs_between_a_stored_message_and_the_page_read_after_it() {
    assert_page_read_under_the_gate(&reads_and_sends(&Ok(newest())));
}

#[test]
fn a_page_read_that_fails_holds_the_gate_to_its_end_and_lets_the_waiting_send_run() {
    assert_page_read_under_the_gate(&reads_and_sends(&Err(HistoryFault::Unclassified)));
}

#[test]
fn a_stored_message_of_the_chat_the_screen_shows_has_its_page_read() {
    let mut held = Held::default();
    assert_eq!(
        page_for(&mut held, OWN, ADA, 1_u8, true, Some(ADA)),
        Some(ADA)
    );
    assert_eq!(held.get(&ADA), Some(&1));
}

#[test]
fn a_message_that_was_not_stored_reads_no_page_and_its_sender_joins_the_contacts() {
    let mut held = Held::default();
    assert_eq!(page_for(&mut held, OWN, ADA, 1_u8, false, Some(ADA)), None);
    assert_eq!(held.get(&ADA), Some(&1));
}

#[test]
fn a_stored_message_of_a_chat_the_screen_does_not_show_reads_no_page() {
    let mut held = Held::default();
    assert_eq!(page_for(&mut held, OWN, ADA, 1_u8, true, Some(BRUNO)), None);
    assert_eq!(page_for(&mut held, OWN, BRUNO, 2_u8, true, None), None);
    // Each sender joins the contacts all the same.
    assert_eq!(held.listed(), [(ADA, 1), (BRUNO, 2)]);
}

#[test]
fn a_message_of_a_linked_device_reads_no_page_and_joins_no_contact() {
    let mut held = Held::default();
    assert_eq!(page_for(&mut held, OWN, OWN, 9_u8, true, Some(OWN)), None);
    assert_eq!(held.get(&OWN), None);
}

#[test]
fn a_new_sender_joins_the_contacts_before_its_page_is_read() {
    let held: RefCell<Held<u8>> = RefCell::default();
    let log: Log = Rc::default();
    let (held, log) = (&held, &log);
    let ((), page) = LocalSet::new().block_on(
        &runtime(),
        read_under_gate(
            &Mutex::new(()),
            async {},
            |(): &()| page_for(&mut held.borrow_mut(), OWN, ADA, 1, true, Some(ADA)),
            |from| async move {
                // The page read finds the sender among the contacts.
                assert_eq!(held.borrow().get(&from), Some(&1));
                log.borrow_mut().push("page");
                Ok(newest())
            },
        ),
    );
    assert_eq!(page, Some(newest()));
    assert_eq!(*log.borrow(), ["page"]);
}
