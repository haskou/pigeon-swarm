// SPDX-License-Identifier: AGPL-3.0-only
//! The text of a send on a paused clock: it is given to the profile before the
//! send waits for anything, whatever holds the send up, so a lock or a quit
//! never drops it.

use std::cell::Cell;
use std::rc::Rc;
use std::time::Duration;

use pigeon_sdk::HandleError;
use pigeon_sdk::error::SdkError;
use tokio::sync::{mpsc, oneshot};
use tokio::task::{LocalSet, spawn_local};
use tokio::time::Instant;

use crate::backend::chat::account::recording::{Call, INBOX, Recording, STORED, account, own};
use crate::backend::chat::calls::{Confirm, confirm_in_turn};
use crate::backend::chat::inbox;
use crate::backend::chat::retry::resend_waiting;
use crate::backend::chat::session::{ChatSession, Shared, SharedState, key_of};
use crate::backend::chat::talk::{Stored, Typed, send, send_in_turn};
use crate::backend::chat::thread::{shut_down, spawn};
use crate::backend::chat::timing::RECEIVE_WINDOW;
use crate::backend::settings::LibrarySettings;
use crate::port::chat::{MessageText, RowKey, SendFault, StoreFault};

/// How long a node stays silent here: longer than any limit of the app.
const SILENT: Duration = Duration::from_hours(1);

/// What holds a send up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Behind {
    /// A quiet read of the inbox.
    QuietRead,
    /// The read that catches up after a command cut a quiet one.
    CatchUp,
    /// The read of the inbox before a retry.
    ReadOfARetry,
    /// The confirm of another contact.
    Confirm,
    /// Another send.
    Send,
}

/// Each of them.
const BEHIND: [Behind; 5] = [
    Behind::QuietRead,
    Behind::CatchUp,
    Behind::ReadOfARetry,
    Behind::Confirm,
    Behind::Send,
];

impl Behind {
    /// Whether a send waits until this is over. A press ends a quiet read and the
    /// read before a retry.
    fn holds_a_send_up(self) -> bool {
        !matches!(self, Self::QuietRead | Self::ReadOfARetry)
    }
}

/// The answer to one press of "Send".
type Answer = oneshot::Receiver<Result<Stored, StoreFault>>;

/// A runtime with an open account that holds two contacts, at a node that never
/// answers.
fn opened() -> (Recording, SharedState<Recording>) {
    let double = Recording::default();
    let library = LibrarySettings::defaults().expect("the defaults are taken");
    let (events, _read) = mpsc::unbounded_channel();
    let shared = Shared::<Recording>::new(events, library);
    let mut session = ChatSession::new(double.clone(), "/ip4/127.0.0.1/tcp/1".to_owned(), own(9));
    session.rid = Some(INBOX);
    for one in [1, 2].map(account) {
        session.accounts.hold(key_of(&one), one);
    }
    shared.borrow_mut().session = Some(session);
    (double, shared)
}

/// A send of `text` to the first contact, in the place of another text; `asked`
/// is set when the library is asked to send it.
fn press(
    shared: &SharedState<Recording>,
    double: &Recording,
    text: &str,
    asked: &Rc<Cell<bool>>,
) -> Answer {
    let (reply, answer) = oneshot::channel();
    let typed = Typed {
        key: key_of(&account(1)),
        text: MessageText::new(text.to_owned()),
        replaces: Some(RowKey::new([8; 16])),
    };
    let (double, asked) = (double.clone(), Rc::clone(asked));
    send(shared, typed, reply, |state, row| async move {
        assert_eq!(row, RowKey::new(*STORED.as_bytes()));
        send_in_turn(&state, key_of(&account(1)), async |_| {
            double.ask().await;
            asked.set(true);
            Err(SendFault::NotSent)
        })
        .await
    });
    answer
}

/// Lets what `behind` names begin.
async fn begin(behind: Behind, double: &Recording, shared: &SharedState<Recording>) {
    let other = key_of(&account(2));
    match behind {
        Behind::QuietRead | Behind::CatchUp => {
            if behind == Behind::CatchUp {
                double.flood(SILENT);
            }
            let gate = {
                let state = shared.borrow();
                let session = state.session.as_ref().expect("an account");
                Rc::clone(&session.loop_gate)
            };
            let reading = inbox::Reading {
                shared: Rc::clone(shared),
                account: double.clone(),
                rid: INBOX,
                gate,
            };
            let task = spawn_local(inbox::run(reading));
            shared.borrow_mut().track(task);
            tokio::time::sleep(Duration::from_millis(10)).await;
            if behind == Behind::CatchUp {
                // Another command cuts the quiet read; the catch-up begins at the
                // end of its window.
                let commands = shared.borrow().commands.clone();
                let running = commands.begin();
                tokio::time::sleep(Duration::from_millis(10)).await;
                drop(running);
                tokio::time::sleep(RECEIVE_WINDOW).await;
            }
        }
        Behind::ReadOfARetry => {
            double.flood(SILENT);
            double.has_to_send(&[account(2)]);
            let state = Rc::clone(shared);
            let task = spawn_local(async move { resend_waiting(&state).await });
            shared.borrow_mut().track(task);
        }
        Behind::Confirm => {
            let state = Rc::clone(shared);
            let task = spawn_local(async move {
                confirm_in_turn(&state, other, async |_| {
                    tokio::time::sleep(SILENT).await;
                    Confirm::Failed
                })
                .await;
            });
            shared.borrow_mut().track(task);
        }
        Behind::Send => {
            let (reply, _answer) = oneshot::channel::<Result<(), SendFault>>();
            spawn(shared, reply, |state| async move {
                send_in_turn(&state, other, async |_| {
                    tokio::time::sleep(SILENT).await;
                    Ok(())
                })
                .await
            });
        }
    }
    tokio::time::sleep(Duration::from_millis(10)).await;
}

/// Runs `test` on a paused clock.
fn run<T>(test: impl Future<Output = T>) -> T {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .expect("a runtime for the test");
    LocalSet::new().block_on(&runtime, test)
}

/// How many texts were given to the profile.
fn given(double: &Recording) -> usize {
    let replaced = pigeon_sdk::HistoryRowId::from_bytes([8; 16]);
    double.count(&Call::StoreUnsent(key_of(&account(1)), Some(replaced)))
}

#[test]
fn a_text_is_stored_before_its_send_waits_for_anything() {
    for behind in BEHIND {
        run(async {
            let (double, shared) = opened();
            begin(behind, &double, &shared).await;
            let asked = Rc::new(Cell::new(false));
            let begun = Instant::now();
            let answer = press(&shared, &double, "hola", &asked);
            // No other task has run since the press: a quit that is the next
            // command finds the text on its way to the profile.
            assert_eq!(given(&double), 1, "{behind:?}");
            let stored = answer.await.expect("an answer").expect("it is stored");
            assert_eq!(begun.elapsed(), Duration::ZERO, "{behind:?}");
            assert_eq!(!asked.get(), behind.holds_a_send_up(), "{behind:?}");
            drop(stored);
        });
    }
}

#[test]
fn a_send_reaches_the_library_within_one_window_whatever_node_is_silent() {
    for behind in BEHIND {
        let waited = run(async {
            let (double, shared) = opened();
            begin(behind, &double, &shared).await;
            let begun = Instant::now();
            let _answer = press(&shared, &double, "hola", &Rc::new(Cell::new(false)));
            while given(&double) == 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            begun.elapsed()
        });
        assert!(waited <= RECEIVE_WINDOW, "{behind:?}: {waited:?}");
    }
}

#[test]
fn a_send_a_second_before_a_quit_reached_the_library() {
    for behind in BEHIND {
        run(async {
            let (double, shared) = opened();
            begin(behind, &double, &shared).await;
            let asked = Rc::new(Cell::new(false));
            let answer = press(&shared, &double, "hola", &asked);
            tokio::time::sleep(Duration::from_secs(1)).await;
            shut_down(&shared).await;
            let stored = answer.await.expect("an answer").expect("it is stored");
            // Behind a read that the press ended the send was done.
            let held_up = behind.holds_a_send_up();
            assert_eq!(stored.sent.await.is_err(), held_up, "{behind:?}");
            assert_eq!(!asked.get(), held_up, "{behind:?}");
            assert_eq!(double.count(&Call::Closed), 1);
        });
    }
}

#[test]
fn a_quit_given_while_a_store_has_no_answer_is_served_at_once() {
    run(async {
        let (double, shared) = opened();
        double.never_answer_a_store();
        let asked = Rc::new(Cell::new(false));
        let answer = press(&shared, &double, "hola", &asked);
        tokio::time::sleep(Duration::from_millis(10)).await;
        let begun = Instant::now();
        shut_down(&shared).await;
        assert!(begun.elapsed() < Duration::from_secs(1));
        // The library stores what it was given before it closes; the app says
        // that it does not know.
        assert_eq!(given(&double), 1);
        assert!(answer.await.is_err());
        assert!(!asked.get());
        assert_eq!(double.count(&Call::Closed), 1);
    });
}

#[test]
fn a_text_that_cannot_be_stored_is_refused_and_never_sent() {
    run(async {
        let (double, shared) = opened();
        let asked = Rc::new(Cell::new(false));
        double.fail_next_store(HandleError::Busy);
        let busy = press(&shared, &double, "hola", &asked).await;
        let busy = busy.expect("an answer").err();
        assert_eq!(busy, Some(StoreFault::Refused(SendFault::Busy)));
        double.fail_next_store(HandleError::Sdk(SdkError::OwnDeviceRemoved));
        let removed = press(&shared, &double, "hola", &asked).await;
        let removed = removed.expect("an answer").err();
        let expected = StoreFault::Refused(SendFault::DeviceRemoved);
        assert_eq!(removed, Some(expected));
        assert_eq!(given(&double), 2);
        // An empty text and a closed account reach no library.
        let empty = press(&shared, &double, "", &asked).await;
        let empty = empty.expect("an answer").err();
        assert_eq!(empty, Some(StoreFault::Refused(SendFault::Empty)));
        shut_down(&shared).await;
        let closed = press(&shared, &double, "hola", &asked).await;
        let closed = closed.expect("an answer").err();
        assert_eq!(closed, Some(StoreFault::Refused(SendFault::Closed)));
        assert_eq!(given(&double), 2);
        assert!(!asked.get());
    });
}

#[test]
fn two_texts_are_sent_in_the_order_of_their_presses() {
    run(async {
        let (double, shared) = opened();
        let order = Rc::new(std::cell::RefCell::new(Vec::new()));
        let press = |number: u8| {
            let (reply, answer) = oneshot::channel();
            let typed = Typed {
                key: key_of(&account(1)),
                text: MessageText::new("hola".to_owned()),
                replaces: None,
            };
            let (double, order) = (double.clone(), Rc::clone(&order));
            send(&shared, typed, reply, move |state, _| async move {
                send_in_turn(&state, key_of(&account(1)), async |_| {
                    double.ask().await;
                    order.borrow_mut().push(number);
                    Err(SendFault::NotSent)
                })
                .await
            });
            answer
        };
        // The field takes the second press once the first text is stored.
        let first = press(1).await.expect("an answer").expect("it is stored");
        let second = press(2).await.expect("an answer").expect("it is stored");
        assert!(second.sent.await.is_ok() && first.sent.await.is_ok());
        assert_eq!(*order.borrow(), [1, 2]);
    });
}
