// SPDX-License-Identifier: AGPL-3.0-only
//! The read of the inbox under its gate, on doubles of the calls of the
//! library: a stored message has the newest page of its sender read before
//! the gate is let go, so that page comes with its event and no read or send
//! is queued between; a page that could not be read leaves the event bare.

use std::cell::RefCell;
use std::rc::Rc;
use std::time::Duration;

use tokio::sync::Mutex;
use tokio::task::{LocalSet, spawn_local};

use super::read_under_gate;
use crate::port::chat::{
    AccountKey, Direction, HistoryFault, HistoryPosition, HistorySlice, Line, MessageText,
};

/// The calls in the order they ran.
type Log = Rc<RefCell<Vec<&'static str>>>;

/// Ada, the sender of every stored message here.
const ADA: AccountKey = AccountKey::new([1; 32]);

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
    // The gate is let go: the next read or send runs.
    assert!(gate.try_lock().is_ok());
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

#[test]
fn no_read_or_send_runs_between_a_stored_message_and_the_page_read_after_it() {
    let gate = Rc::new(Mutex::new(()));
    let log: Log = Rc::default();
    LocalSet::new().block_on(&runtime(), async {
        let reader = spawn_local({
            let (gate, log) = (Rc::clone(&gate), Rc::clone(&log));
            async move {
                loop {
                    one_read(&gate, &log, Ok(newest())).await;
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
    let log = log.borrow();
    for (place, step) in log.iter().enumerate() {
        if *step == "received" {
            // The page read is the very next call; nothing is queued first.
            assert_eq!(log.get(place + 1), Some(&"page"), "{log:?}");
        }
    }
    assert_eq!(log.iter().filter(|step| **step == "sent").count(), 3);
}
