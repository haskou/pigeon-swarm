// SPDX-License-Identifier: AGPL-3.0-only
//! A text to a contact while the own node was not reached since the start: which
//! of the two calls of the library runs for it, how often, and what the chat shows
//! then. The runtime works on a double of the library, the chat on the model.

use std::rc::Rc;
use std::time::Duration;

use pigeon_sdk::error::{NotKept, SdkError, TransportError, UnsentRefused};
use pigeon_sdk::profile::HistoryWriteError;
use pigeon_sdk::{HandleError, HistoryRowId, OutboxCap};
use tokio::sync::{mpsc, oneshot};
use tokio::task::{LocalSet, spawn_local};
use tokio::time::Instant;

use super::library;
use crate::backend::chat::account::recording::{Call, INBOX, Recording, STORED, account, own};
use crate::backend::chat::mapping::{not_kept, not_sent};
use crate::backend::chat::session::{ChatSession, Shared, SharedState, key_of};
use crate::backend::chat::talk::{Typed, send, send_from_the_inbox, send_or_keep};
use crate::model::shell::{
    Composer, ComposerPhase, Full, Main, Outcome, Outgoing, PortAnswer, SendTicket, Shell,
    ShellEffect, ShellEvent, UserEvent,
};
use crate::port::chat::{
    Direction, HistorySlice, MessageText, RowKey, SendFault, SendOutcome, StartFault, UnsentText,
    UnsentTexts,
};
use crate::port::doubles::chat::{contact, key, line, slice};

/// What the person typed.
const TYPED: &str = "hola";

/// A runtime with an open account that holds the contact 1, and with no inbox: its
/// node is away.
fn away() -> (Recording, SharedState<Recording>) {
    let double = Recording::default();
    let (events, _read) = mpsc::unbounded_channel();
    let shared = Shared::<Recording>::new(events, library());
    let mut session = ChatSession::new(double.clone(), "/ip4/127.0.0.1/tcp/1".to_owned(), own(9));
    session.open_fault = Some(StartFault::Unreachable);
    session.accounts.hold(key(1), account(1));
    shared.borrow_mut().session = Some(session);
    (double, shared)
}

/// The inbox of `shared` is open from now on.
fn open_the_inbox(shared: &SharedState<Recording>) {
    if let Some(session) = shared.borrow_mut().session.as_mut() {
        session.rid = Some(INBOX);
    }
}

/// Such a runtime with an open inbox.
fn reached() -> (Recording, SharedState<Recording>) {
    let (double, shared) = away();
    open_the_inbox(&shared);
    (double, shared)
}

/// The text of `row` to the contact 1, by the calls of the double.
async fn goes(shared: &SharedState<Recording>, row: HistoryRowId) -> Result<RowKey, SendFault> {
    send_or_keep(
        shared,
        key(1),
        async |talk, _| {
            let sent = talk.handle.answer_send(row).await;
            sent.map_err(|error| not_sent(&error))
        },
        async |talk| {
            let kept = talk.handle.answer_keep(&talk.account, row).await;
            kept.map_err(|error| not_kept(&error))
        },
    )
    .await
    .map(|row| RowKey::new(*row.as_bytes()))
}

/// The send of [`STORED`].
const SENT: Call = Call::SendUnsent(STORED);

/// The keep of `row`.
fn kept(row: HistoryRowId) -> Call {
    Call::KeepText(key_of(&account(1)), row)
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

/// The error of a library whose inbox is open.
const EXISTS: HandleError = HandleError::ReceiverExists;

/// The error of a library whose inbox is gone.
const GONE: HandleError = HandleError::UnknownReceiver;

/// The answer of a text that is a message.
const DONE: Result<RowKey, SendFault> = Ok(RowKey::new(*STORED.as_bytes()));

#[test]
fn with_an_open_inbox_a_text_is_sent_and_not_kept() {
    run(async {
        let (double, shared) = reached();
        assert_eq!(goes(&shared, STORED).await, DONE);
        assert_eq!(double.calls(), [SENT]);
    });
}

#[test]
fn with_no_open_inbox_a_text_is_kept_and_not_sent() {
    for fault in [
        None,
        Some(StartFault::Unreachable),
        Some(StartFault::Refused),
    ] {
        run(async {
            let (double, shared) = away();
            shared.borrow_mut().open_came_to(fault);
            assert_eq!(goes(&shared, STORED).await, DONE);
            assert_eq!(double.calls(), [kept(STORED)], "{fault:?}");
        });
    }
}

#[test]
fn a_text_not_kept_because_an_inbox_opens_is_sent_once_that_open_has_ended() {
    /// How long the open goes on.
    const OPENS: Duration = Duration::from_secs(20);
    run(async {
        let (double, shared) = away();
        double.fail_next_keeps(vec![EXISTS]);
        let opening = {
            let state = shared.borrow();
            Rc::clone(&state.session.as_ref().expect("an account").opening)
        };
        let state = Rc::clone(&shared);
        spawn_local(async move {
            let _open_runs = opening.lock().await;
            tokio::time::sleep(OPENS).await;
            open_the_inbox(&state);
        });
        tokio::task::yield_now().await;
        let begun = Instant::now();
        assert_eq!(goes(&shared, STORED).await, DONE);
        assert_eq!(begun.elapsed(), OPENS);
        assert_eq!(double.calls(), [kept(STORED), SENT]);
        assert_eq!(double.times_of(&SENT), [begun + OPENS]);
    });
}

#[test]
fn a_text_not_sent_because_the_inbox_is_gone_is_kept() {
    run(async {
        let (double, shared) = reached();
        double.fail_next_sends(vec![GONE]);
        assert_eq!(goes(&shared, STORED).await, DONE);
        assert_eq!(double.calls(), [SENT, kept(STORED)]);
    });
}

/// Ends of one call after which the other one is never made, each new.
fn ends() -> Vec<HandleError> {
    let sdk = HandleError::Sdk;
    vec![
        HandleError::Closed,
        HandleError::ActorPanicked,
        HandleError::Busy,
        sdk(SdkError::Transport(TransportError::TimedOut)),
        sdk(SdkError::OwnDeviceRemoved),
        sdk(SdkError::VerifiedIdentityChanged),
        sdk(SdkError::HistoryWrite(HistoryWriteError::Unavailable)),
        sdk(SdkError::HistoryWrite(HistoryWriteError::ProfileFull)),
        sdk(SdkError::OutboxFull(OutboxCap::Device)),
        sdk(UnsentRefused::NotThere.into()),
        sdk(NotKept::NoInbox.into()),
        sdk(SdkError::NothingReceived),
    ]
}

#[test]
fn after_any_other_end_of_one_call_the_other_call_is_never_made() {
    // The error with which each call names the other one is no end of its own for
    // the other call.
    for error in ends().into_iter().chain([GONE]) {
        let shown = format!("{error:?}");
        run(async {
            let (double, shared) = away();
            double.fail_next_keeps(vec![error]);
            // The inbox opens during the call, so a send would find it.
            let state = Rc::clone(&shared);
            spawn_local(async move { open_the_inbox(&state) });
            assert!(goes(&shared, STORED).await.is_err(), "{shown}");
            assert_eq!(double.calls(), [kept(STORED)], "{shown}");
        });
    }
    for error in ends().into_iter().chain([EXISTS]) {
        let shown = format!("{error:?}");
        run(async {
            let (double, shared) = reached();
            double.fail_next_sends(vec![error]);
            assert!(goes(&shared, STORED).await.is_err(), "{shown}");
            assert_eq!(double.calls(), [SENT], "{shown}");
        });
    }
}

#[test]
fn two_calls_that_name_each_other_for_ever_end_after_one_round_as_not_sent() {
    let for_ever = |error: fn() -> HandleError| (0..100).map(|_| error()).collect::<Vec<_>>();
    for opens in [true, false] {
        for (double, shared) in [away(), reached()] {
            run(async {
                double.fail_next_keeps(for_ever(|| EXISTS));
                double.fail_next_sends(for_ever(|| GONE));
                if opens {
                    // The open ended, and its inbox is there after the first call.
                    let state = Rc::clone(&shared);
                    spawn_local(async move { open_the_inbox(&state) });
                }
                let answer = goes(&shared, STORED).await;
                assert_eq!(answer, Err(SendFault::Unclassified));
                assert!(double.count(&SENT) <= 1 && double.count(&kept(STORED)) == 1);
                assert!(double.calls().len() <= 2, "{:?}", double.calls());
            });
        }
    }
}

#[test]
fn a_text_waits_for_the_send_that_runs_before_it_is_kept() {
    run(async {
        let (double, shared) = away();
        let lock = {
            let state = shared.borrow();
            Rc::clone(&state.session.as_ref().expect("an account").send_lock)
        };
        let held = lock.lock().await;
        let state = Rc::clone(&shared);
        let task = spawn_local(async move { goes(&state, STORED).await });
        tokio::time::sleep(Duration::from_secs(60)).await;
        assert_eq!(double.calls(), []);
        drop(held);
        assert_eq!(task.await.expect("an answer"), DONE);
        assert_eq!(double.calls(), [kept(STORED)]);
    });
}

#[test]
fn the_text_of_a_stored_message_is_neither_sent_nor_kept_nor_stored_with_no_open_inbox() {
    run(async {
        let (double, shared) = away();
        let again = async || {
            send_from_the_inbox(&shared, key(1), async |talk, _| {
                let sent = talk.handle.answer_send(STORED).await;
                sent.map_err(|error| not_sent(&error))
            })
            .await
        };
        // The fault of a node that is not reached: its text is the one of today.
        assert_eq!(again().await, Err(SendFault::Unreachable));
        assert_eq!(double.calls(), []);
        // The control: with an inbox it is sent.
        open_the_inbox(&shared);
        assert_eq!(again().await, Ok(STORED));
        assert_eq!(double.calls(), [SENT]);
        // An inbox that is gone keeps nothing either.
        double.fail_next_sends(vec![GONE]);
        assert_eq!(again().await, Err(SendFault::Unclassified));
        assert_eq!(double.calls(), [SENT, SENT]);
    });
}

/// The chat with the contact 1 over a runtime.
struct Chat {
    double: Recording,
    shared: SharedState<Recording>,
    shell: Shell,
}

/// The text of the profile behind `row`.
fn key_of_row(row: HistoryRowId) -> RowKey {
    RowKey::new(*row.as_bytes())
}

impl Chat {
    /// The chat over an account whose node is away.
    fn away() -> Self {
        let (double, shared) = away();
        let mut chat = Self {
            double,
            shared,
            shell: Shell::new(),
        };
        chat.open_again();
        chat
    }

    /// The app after an unlock, with the chat open.
    fn open_again(&mut self) {
        self.shell = Shell::new();
        self.shell.contacts.rows = vec![contact(1, "Ada"), contact(2, "Bruno")];
        self.enter_chat();
    }

    /// The chat is opened, and its newest page is read from the profile.
    fn enter_chat(&mut self) {
        self.moved(ShellEvent::User(UserEvent::ChatPressed(key(2))));
        self.moved(ShellEvent::User(UserEvent::ChatPressed(key(1))));
        self.page_is_read();
    }

    fn moved(&mut self, event: ShellEvent) -> ShellEffect {
        match self.shell.apply(event) {
            Outcome::Moved(effect) => effect,
            Outcome::Refused(refusal) => panic!("refused: {refusal:?}"),
        }
    }

    /// The newest page of the profile: its messages, and what was not sent.
    fn page(&self) -> HistorySlice {
        let own = |(place, row): (usize, HistoryRowId)| {
            let place = u64::try_from(place).expect("a short history");
            let mut line = line(place, Direction::Sent, TYPED, 0);
            line.row = key_of_row(row);
            line
        };
        let lines = self.double.history().into_iter().enumerate().map(own);
        let texts = self.double.unsent().into_iter().map(|row| UnsentText {
            row: key_of_row(row),
            text: MessageText::new(TYPED.to_owned()),
        });
        HistorySlice {
            unsent: Some(UnsentTexts {
                texts: texts.collect(),
                unreadable: 0,
            }),
            ..slice(lines.collect())
        }
    }

    fn page_is_read(&mut self) {
        let answer = Ok(self.page());
        self.moved(ShellEvent::Port(PortAnswer::PageLoaded {
            with: key(1),
            older: None,
            answer,
        }));
    }

    /// Serves `effect`, a send, to its end; gives what the chat asks for then.
    async fn serve(&mut self, effect: ShellEffect) -> ShellEffect {
        let ShellEffect::Send { to, what, ticket } = effect else {
            panic!("no send: {effect:?}");
        };
        let sent = match what {
            Outgoing::Typed { text, replaces } => {
                let (reply, answer) = oneshot::channel();
                let typed = Typed {
                    key: to,
                    text,
                    replaces,
                };
                send(&self.shared, typed, reply, |state, row| async move {
                    let row = HistoryRowId::from_bytes(*row.bytes());
                    let row = goes(&state, row).await?;
                    Ok(SendOutcome {
                        row,
                        warned: false,
                        slice: HistorySlice::default(),
                    })
                });
                let stored = answer.await.expect("an answer").expect("it is stored");
                self.moved(ShellEvent::Port(PortAnswer::TextStored {
                    to,
                    ticket,
                    answer: Ok(stored.row),
                }));
                stored.sent.await.expect("an answer")
            }
            Outgoing::Unsent(row) => {
                let row = HistoryRowId::from_bytes(*row.bytes());
                goes(&self.shared, row).await.map(|row| SendOutcome {
                    row,
                    warned: false,
                    slice: HistorySlice::default(),
                })
            }
            Outgoing::Again(_) => panic!("no message of the history is sent"),
        };
        let answer = sent.map(|sent| SendOutcome {
            slice: self.page(),
            ..sent
        });
        self.moved(ShellEvent::Port(PortAnswer::Sent { to, ticket, answer }))
    }

    /// The person presses Send with [`TYPED`] in the field.
    async fn press(&mut self) -> ShellEffect {
        let effect = self.moved(ShellEvent::User(UserEvent::SendSubmitted {
            to: key(1),
            text: MessageText::new(TYPED.to_owned()),
        }));
        self.serve(effect).await
    }

    fn composer(&self) -> Composer {
        self.shell.composer(key(1))
    }

    /// The texts drawn as not sent: the ones refused in this run, each with why, and
    /// how many more of the profile.
    fn not_sent(&self) -> (Vec<Option<SendFault>>, usize) {
        let Main::Conversation(chat) = &self.shell.main else {
            panic!("no chat is open");
        };
        let rows = self.shell.pending_of(key(1));
        let refused = rows.iter().map(|row| row.failed).collect();
        (refused, self.shell.left_unsent(chat).texts.len())
    }

    /// How many messages of the history are drawn.
    fn messages(&self) -> usize {
        match &self.shell.main {
            Main::Conversation(chat) => chat.lines.len(),
            _ => panic!("no chat is open"),
        }
    }

    /// The calls that store, keep and send a text, in order.
    fn calls(&self) -> Vec<Call> {
        self.double.calls()
    }
}

/// The store of a text of the contact 1 in the place of `replaces`.
fn store(replaces: Option<HistoryRowId>) -> Call {
    Call::StoreUnsent(key_of(&account(1)), replaces)
}

/// The row of the second text the double stores.
const SECOND: HistoryRowId = HistoryRowId::from_bytes([4; 16]);

/// An error of the library for want of room in the history.
fn no_room(error: HistoryWriteError) -> HandleError {
    HandleError::Sdk(SdkError::HistoryWrite(error))
}

#[test]
fn a_kept_text_is_a_message_of_the_chat_and_the_field_is_empty() {
    run(async {
        let mut chat = Chat::away();
        chat.press().await;
        assert_eq!(chat.calls(), [store(None), kept(STORED)]);
        assert_eq!(chat.not_sent(), (vec![], 0));
        assert_eq!((chat.messages(), chat.composer().refill), (1, None));
        // The same after the app was opened again.
        chat.open_again();
        assert_eq!((chat.messages(), chat.not_sent()), (1, (vec![], 0)));
    });
}

#[test]
fn a_text_that_keep_text_refused_for_room_goes_back_to_the_field_and_the_next_press_replaces_its_row()
 {
    for (error, full) in [
        (HistoryWriteError::ConversationFull, Full::Chat),
        (HistoryWriteError::ProfileFull, Full::Device),
    ] {
        for opened_meanwhile in [false, true] {
            run(async {
                let mut chat = Chat::away();
                chat.double.fail_next_keeps(vec![no_room(error)]);
                chat.press().await;
                assert_eq!(chat.calls(), [store(None), kept(STORED)]);
                // The text is in the field under the notice, and drawn nowhere else,
                // also after the chat was left and opened again.
                for _ in 0..2 {
                    let composer = chat.composer();
                    assert_eq!(composer.phase, ComposerPhase::Full(full));
                    let held = composer.refill.expect("the text is back");
                    assert_eq!(held.as_text(), TYPED);
                    assert_eq!(composer.unsent, Some(key_of_row(STORED)));
                    assert_eq!(chat.not_sent(), (vec![], 0));
                    chat.enter_chat();
                }
                assert_eq!(chat.double.unsent(), [STORED]);

                // A lock loses nothing: the text is not sent, once, and no draft.
                assert!(!chat.shell.holds_a_draft() && !chat.shell.waits_for_a_send());
                let mut after_a_lock = Chat {
                    double: chat.double.clone(),
                    shared: Rc::clone(&chat.shared),
                    shell: Shell::new(),
                };
                after_a_lock.open_again();
                assert_eq!(after_a_lock.not_sent(), (vec![], 1));
                assert_eq!(after_a_lock.composer().refill, None);

                // The next press stores its text in the place of the first one, and
                // the call after it is for the new row only.
                if opened_meanwhile {
                    open_the_inbox(&chat.shared);
                }
                chat.press().await;
                let last = if opened_meanwhile {
                    Call::SendUnsent(SECOND)
                } else {
                    kept(SECOND)
                };
                let calls = [store(None), kept(STORED), store(Some(STORED)), last];
                assert_eq!(chat.calls(), calls, "{error:?}");
                assert_eq!(chat.double.unsent(), []);
                assert_eq!(chat.double.history(), [SECOND]);
                assert_eq!((chat.messages(), chat.not_sent()), (1, (vec![], 0)));
            });
        }
    }
}

#[test]
fn a_text_that_a_full_queue_did_not_keep_stays_in_the_chat_and_try_again_stores_nothing() {
    // The contrast of the test above: the way out is to wait, not to make room.
    run(async {
        let mut chat = Chat::away();
        let full = HandleError::Sdk(SdkError::OutboxFull(OutboxCap::Device));
        chat.double.fail_next_keeps(vec![full]);
        chat.press().await;
        assert_eq!(chat.composer().refill, None);
        assert_eq!(chat.composer().phase, ComposerPhase::Ready);
        assert_eq!(chat.not_sent(), (vec![Some(SendFault::OutboxFull)], 0));
        let ticket = chat.shell.pending_of(key(1))[0].ticket;
        retry(&mut chat, ticket).await;
        assert_eq!(chat.calls(), [store(None), kept(STORED), kept(STORED)]);
        assert_eq!((chat.messages(), chat.not_sent()), (1, (vec![], 0)));
    });
}

/// "Try again" under the refused text of `ticket`.
async fn retry(chat: &mut Chat, ticket: SendTicket) {
    let press = UserEvent::RetryPendingPressed(ticket);
    let effect = chat.moved(ShellEvent::User(press));
    chat.serve(effect).await;
}

#[test]
fn every_other_refusal_of_a_keep_leaves_the_text_in_the_chat_with_its_cause() {
    let sdk = HandleError::Sdk;
    for (error, fault) in [
        (sdk(NotKept::IdentityChanged.into()), SendFault::KeysChanged),
        (sdk(NotKept::NoInbox.into()), SendFault::NoInbox),
        (sdk(NotKept::NotAccepted.into()), SendFault::NotAccepted),
        (sdk(SdkError::ProfileNotAContact), SendFault::NotAContact),
        (sdk(SdkError::NoActiveDevice), SendFault::NoDevice),
        (sdk(SdkError::VerifiedIdentityChanged), SendFault::Paused),
        (sdk(SdkError::OwnDeviceRemoved), SendFault::DeviceRemoved),
        (no_room(HistoryWriteError::Damaged), SendFault::StoreFailed),
        (HandleError::Busy, SendFault::Busy),
        (sdk(SdkError::NothingReceived), SendFault::Unclassified),
    ] {
        run(async {
            let mut chat = Chat::away();
            chat.double.fail_next_keeps(vec![error]);
            let effect = chat.press().await;
            assert_eq!(chat.calls(), [store(None), kept(STORED)], "{fault:?}");
            assert_eq!(chat.not_sent(), (vec![Some(fault)], 0));
            assert_eq!(chat.composer().refill, None, "{fault:?}");
            assert_eq!(chat.double.unsent(), [STORED]);
            // The list says how the trust in the contact changed.
            let keys = matches!(fault, SendFault::Paused | SendFault::KeysChanged);
            assert_eq!(effect != ShellEffect::None, keys, "{fault:?}: {effect:?}");
        });
    }
}

#[test]
fn a_keep_with_no_known_end_is_read_from_the_profile_and_never_made_again() {
    let read = ShellEffect::LoadPage {
        with: key(1),
        older: None,
    };
    for error in [
        || HandleError::Closed,
        || HandleError::ActorPanicked,
        || HandleError::Sdk(UnsentRefused::NotThere.into()),
    ] {
        for stored in [true, false] {
            run(async {
                let shown = format!("{:?} {stored}", error());
                let says_nothing = matches!(error(), HandleError::Sdk(_));
                let mut chat = Chat::away();
                chat.double.fail_next_keeps(vec![error()]);
                assert_eq!(chat.press().await, read, "{shown}");
                let refused = chat.not_sent().0;
                let doubt = (!says_nothing).then_some(Some(SendFault::Closed));
                assert_eq!(refused, Vec::from_iter(doubt), "{shown}");
                if stored {
                    // The library had kept it when its answer was lost.
                    let row = chat.double.answer_keep(&account(1), STORED).await;
                    assert!(row.is_ok(), "{shown}");
                }
                let calls = chat.calls().len();
                chat.page_is_read();
                let (rows, left) = chat.not_sent();
                let not_sent = rows.len() + left;
                let places = (chat.messages(), not_sent);
                assert_eq!(places, if stored { (1, 0) } else { (0, 1) }, "{shown}");
                chat.enter_chat();
                assert_eq!(chat.calls().len(), calls, "{shown}: a call was made");
                assert_eq!(chat.double.count(&SENT), 0);
            });
        }
    }
}
