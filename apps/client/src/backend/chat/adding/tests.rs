// SPDX-License-Identifier: AGPL-3.0-only
//! The order of an add: the answer comes before any later request to a node of
//! the contact, and what the confirm finds after it is recorded and told. Then
//! what a search asks the library for, and the read of a pasted card text in
//! the client: it reaches the text reader of the account library as pasted, and
//! a refusal keeps its typed fault. The case table of the reader (spellings,
//! line ends, padding, every size edge) is in the library; these tests hold the
//! wiring. A card cannot be made outside the library, so they read a text
//! worked out apart from it (a script writing the card bytes in upper-case
//! Crockford base32).

use std::cell::RefCell;
use std::rc::Rc;

use pigeon_sdk::HandleError;
use pigeon_sdk::contact_card::{CARD_TEXT_PREFIX, MAX_CARD_TEXT_BYTES, MAX_CARD_TEXT_INPUT_BYTES};
use pigeon_sdk::profile::username::HandleLookup;
use tokio::sync::mpsc::UnboundedReceiver;
use tokio::sync::oneshot;
use tokio::task::{LocalSet, yield_now};
use tokio::time::Instant;

use super::{AddCalls, AddFailed, Asked, asked_of, card_of_text, holders, leave, run, to_compare};
use crate::backend::chat::account::recording::{account, own};
use crate::backend::chat::calls::{Confirm, confirm_in_turn};
use crate::backend::chat::list::Listed;
use crate::backend::chat::removal::tests::{Idle, hold};
use crate::backend::chat::session::{ChatSession, Shared, SharedState, key_of};
use crate::backend::chat::thread::{shut_down, spawn_answering};
use crate::backend::chat::timing::CONFIRM_WAIT_START;
use crate::backend::settings::LibrarySettings;
use crate::port::chat::{
    AddAnswer, AddFault, Added, ChatEvent, ContactLine, PasteFault, SearchText,
};
use crate::port::doubles::chat::{added, by_username, key};

/// A card of the account `[1; 32]` naming one node, as its text form.
pub(in crate::backend::chat) const CARD_TEXT: &str = "PIGEON://CARD/080G2081040G2081040G2081040G2081040G2081040G2081040G20806420M0000430Z8D50CK0090804920081040G2081040G2081040G2081040G2081040G2081040G2081";

#[test]
fn the_card_text_bounds_are_the_ones_the_qr_tests_of_the_shell_use() {
    // `model/shell/tests/qr.rs` draws a code of the longest text and may not name the library.
    assert_eq!(CARD_TEXT_PREFIX, "PIGEON://CARD/");
    assert_eq!(MAX_CARD_TEXT_BYTES, 1714);
}

#[test]
fn a_card_text_is_read_to_the_card_it_spells() {
    let card = card_of_text(CARD_TEXT).expect("a canonical card text");
    assert_eq!(card.account_bytes(), &[1; 32]);
    assert_eq!(card.node_addresses().count(), 1);
}

#[test]
fn the_text_a_person_copies_is_the_text_the_library_reads() {
    let card = card_of_text(CARD_TEXT).expect("a canonical card text");
    assert_eq!(card.to_text(), CARD_TEXT);
}

#[test]
fn a_text_without_the_card_prefix_is_not_a_card() {
    let hex = "02".to_owned() + &"00".repeat(33);
    for text in ["", "hello", "PIGEON://INVITE/080G", hex.as_str()] {
        assert_eq!(card_of_text(text).err(), Some(PasteFault::NotACard));
    }
}

#[test]
fn a_text_past_the_size_cap_is_too_large_even_with_the_wrong_prefix() {
    let past = "x".repeat(MAX_CARD_TEXT_INPUT_BYTES + 1);
    assert_eq!(card_of_text(&past).err(), Some(PasteFault::TooLarge));
    let at_the_cap = "x".repeat(MAX_CARD_TEXT_INPUT_BYTES);
    assert_eq!(card_of_text(&at_the_cap).err(), Some(PasteFault::NotACard));
}

#[test]
fn a_text_with_the_sign_of_a_full_username_goes_to_the_library_unchanged() {
    for text in [
        "ana#K7Q2-M9XD-3F6T-HW48",
        " Ana#k7q2m9xd3f6thw48\r\n",
        "#",
        "a#b#c",
        "ana #",
    ] {
        let typed = SearchText::new(text.to_owned());
        assert_eq!(asked_of(&typed), Asked::Full(text));
    }
}

#[test]
fn a_text_without_the_sign_is_a_username_with_no_spaces_around_it() {
    // A compatibility form of the sign separates nothing in the library.
    for (text, name) in [
        ("  ana \n", "ana"),
        ("a na", "a na"),
        ("ana\u{ff03}K7", "ana\u{ff03}K7"),
    ] {
        let typed = SearchText::new(text.to_owned());
        assert_eq!(asked_of(&typed), Asked::Name(name));
    }
}

#[test]
fn a_full_username_with_no_record_has_no_holder() {
    assert_eq!(holders(HandleLookup::NotFound), []);
    assert_eq!(holders(HandleLookup::Accounts(Vec::new())), []);
}

/// The calls of one add of the account 1, which answer at once and write down
/// that they came.
struct Calls {
    /// The runtime the add runs on: the gate is looked at in each call.
    shared: SharedState<Idle>,
    /// The calls, in the order they came.
    came: Rc<RefCell<Vec<&'static str>>>,
    /// What the add of the library came to.
    store: Result<(), AddFailed>,
    /// What the local reads gave.
    read: Result<Added, AddFault>,
    /// What the store says of the contact after the library failed.
    look: Listed<ContactLine>,
    /// What the confirm came to; `None` for a node that never answers.
    confirm: Option<Confirm>,
}

impl Calls {
    /// The call `name` came, while the gate of the inbox loop is `held`.
    fn came(&self, name: &'static str, held: bool) {
        let state = self.shared.borrow();
        let session = state.session.as_ref().expect("a session");
        assert_eq!(session.loop_gate.try_lock().is_err(), held, "{name}");
        self.came.borrow_mut().push(name);
    }
}

#[expect(
    clippy::unused_async_trait_impl,
    reason = "a double: the calls of the trait answer at once"
)]
impl AddCalls for Calls {
    type Stored = ();

    async fn store(&self) -> Result<(), AddFailed> {
        self.came("store", true);
        self.store
    }

    async fn read(&self, (): &()) -> Result<Added, AddFault> {
        self.came("read", true);
        self.read.clone()
    }

    async fn look(&self) -> Listed<ContactLine> {
        self.came("look", true);
        self.look.clone()
    }

    async fn confirm(&self) -> Confirm {
        self.came("confirm", true);
        match self.confirm {
            Some(outcome) => outcome,
            None => std::future::pending().await,
        }
    }

    async fn fetch_name(&self) {
        self.came("fetch the name", false);
    }
}

/// Runs `test` on a runtime of one thread, over a session that holds the
/// contact 1, added from its card, and the events it sends.
fn on_runtime(test: impl AsyncFnOnce(SharedState<Idle>, UnboundedReceiver<ChatEvent>)) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("a runtime for the test");
    let library = LibrarySettings::defaults().expect("the defaults are taken");
    let (sender, events) = tokio::sync::mpsc::unbounded_channel();
    let shared = Shared::<Idle>::new(sender, library);
    let mut session = ChatSession::new(Idle, "/ip4/127.0.0.1/tcp/4003".to_owned(), own(9));
    hold(&mut session, 1);
    shared.borrow_mut().session = Some(session);
    LocalSet::new().block_on(&runtime, test(shared, events));
}

/// The answer of an add.
type Reply = oneshot::Receiver<Result<AddAnswer, AddFault>>;

/// Starts an add as a command of the person, with the confirm `confirm`, and
/// lets every task that is ready run: the answer and the calls that came.
async fn started(
    shared: &SharedState<Idle>,
    change: impl FnOnce(&mut Calls),
) -> (Reply, Rc<RefCell<Vec<&'static str>>>) {
    let came = Rc::new(RefCell::new(Vec::new()));
    let mut calls = Calls {
        shared: Rc::clone(shared),
        came: Rc::clone(&came),
        store: Ok(()),
        read: Ok(added(1, "Ada")),
        look: Listed::No,
        confirm: Some(Confirm::Done),
    };
    change(&mut calls);
    let (reply, answer) = oneshot::channel();
    spawn_answering(shared, reply, |state, answer| async move {
        run(&state, key(1), &calls, answer).await;
    });
    for _ in 0..20 {
        yield_now().await;
    }
    (answer, came)
}

#[test]
fn an_add_answers_when_the_contact_is_stored_and_waits_for_no_confirm() {
    on_runtime(async |shared, mut events| {
        let (mut answer, came) = started(&shared, |calls| calls.confirm = None).await;
        assert_eq!(answer.try_recv(), Ok(Ok(added(1, "Ada").into())));
        assert_eq!(*came.borrow(), ["store", "read", "confirm"]);
        // What follows the answer is no command of the person.
        assert!(!shared.borrow().commands.any_runs());
        assert_eq!(events.try_recv().ok(), None);

        // A lock ends the wait: nothing follows, and nothing holds the gate.
        let gate = Rc::clone(&shared.borrow().session.as_ref().expect("held").loop_gate);
        assert!(gate.try_lock().is_err());
        shut_down(&shared).await;
        assert!(gate.try_lock().is_ok());
        assert_eq!(*came.borrow(), ["store", "read", "confirm"]);
        assert_eq!(events.try_recv().ok(), None);
    });
}

#[test]
fn what_the_confirm_finds_after_the_answer_is_recorded_and_told_once() {
    let whole = ["store", "read", "confirm", "fetch the name"];
    for (outcome, calls, waits) in [
        (Confirm::Done, &whole[..], false),
        (Confirm::NoTarget, &whole[..], false),
        // The tick tries it again.
        (Confirm::Failed, &whole[..], true),
        // Another account answered: nothing is asked of the nodes again.
        (Confirm::OtherAccount, &whole[..3], false),
    ] {
        on_runtime(async |shared, mut events| {
            let (mut answer, came) = started(&shared, |calls| calls.confirm = Some(outcome)).await;
            assert_eq!(
                answer.try_recv(),
                Ok(Ok(added(1, "Ada").into())),
                "{outcome:?}"
            );
            assert_eq!(*came.borrow(), calls, "{outcome:?}");
            let told = events.try_recv().ok();
            assert_eq!(told, Some(ChatEvent::ContactsChanged), "{outcome:?}");
            assert_eq!(events.try_recv().ok(), None, "{outcome:?}");
            let state = shared.borrow();
            let session = state.session.as_ref().expect("a session");
            let later = Instant::now() + CONFIRM_WAIT_START;
            let waiting = session.accounts.next_to_confirm(None, later).is_some();
            assert_eq!(waiting, waits, "{outcome:?}");
        });
    }
}

#[test]
fn an_add_the_library_refused_asks_for_nothing_more_and_tells_nothing() {
    on_runtime(async |shared, mut events| {
        let refused = Err(AddFailed::NotStored(AddFault::Unreachable));
        let (mut answer, came) = started(&shared, |calls| calls.store = refused).await;
        assert_eq!(answer.try_recv(), Ok(Err(AddFault::Unreachable)));
        assert_eq!(*came.borrow(), ["store"]);
        assert_eq!(events.try_recv().ok(), None);
        assert!(!shared.borrow().commands.any_runs());
    });
}

#[test]
fn a_store_error_after_the_account_was_kept_is_an_add_that_ended() {
    let row = by_username(1, "Ada");
    on_runtime(async |shared, mut events| {
        let (mut answer, came) = started(&shared, |calls| {
            calls.store = Err(AddFailed::MayBeKept(AddFault::Store));
            calls.look = Listed::Row(row.clone());
        })
        .await;
        assert_eq!(answer.try_recv(), Ok(Ok(AddAnswer::Kept(row))));
        assert_eq!(
            *came.borrow(),
            ["store", "look", "confirm", "fetch the name"]
        );
        assert_eq!(events.try_recv().ok(), Some(ChatEvent::ContactsChanged));
    });
}

#[test]
fn a_store_error_says_what_the_stored_contact_says_and_asks_for_nothing_more() {
    for (look, told) in [
        (Listed::No, AddFault::Store),
        (Listed::NotKnown, AddFault::NotKnown),
    ] {
        on_runtime(async |shared, mut events| {
            let (mut answer, came) = started(&shared, |calls| {
                calls.store = Err(AddFailed::MayBeKept(AddFault::Store));
                calls.look = look;
            })
            .await;
            assert_eq!(answer.try_recv(), Ok(Err(told)));
            assert_eq!(*came.borrow(), ["store", "look"], "{told:?}");
            assert_eq!(events.try_recv().ok(), None, "{told:?}");
        });
    }
}

#[test]
fn a_stored_contact_whose_answer_cannot_be_read_is_confirmed_all_the_same() {
    let row = by_username(1, "Ada");
    for (look, told) in [
        (Listed::Row(row.clone()), Ok(AddAnswer::Kept(row))),
        // The library said that it stored the contact, so no answer says that
        // it was not added.
        (Listed::No, Err(AddFault::NotKnown)),
        (Listed::NotKnown, Err(AddFault::NotKnown)),
    ] {
        on_runtime(async |shared, mut events| {
            let (mut answer, came) = started(&shared, |calls| {
                calls.read = Err(AddFault::Unclassified);
                calls.look = look;
            })
            .await;
            assert_eq!(answer.try_recv(), Ok(told.clone()), "{told:?}");
            assert_eq!(
                *came.borrow(),
                ["store", "read", "look", "confirm", "fetch the name"],
                "{told:?}"
            );
            let event = events.try_recv().ok();
            assert_eq!(event, Some(ChatEvent::ContactsChanged), "{told:?}");
        });
    }
}

#[test]
fn a_later_confirm_that_proves_another_account_is_told_too() {
    for (outcome, told) in [
        (Confirm::OtherAccount, Some(ChatEvent::ContactsChanged)),
        (Confirm::Failed, None),
        (Confirm::Done, None),
    ] {
        on_runtime(async |shared, mut events| {
            let came_to = confirm_in_turn(&shared, key(1), async |_contact| outcome).await;
            assert_eq!(came_to, outcome);
            assert_eq!(events.try_recv().ok(), told, "{outcome:?}");
        });
    }
}

#[test]
fn only_the_account_that_was_asked_for_is_compared_after_a_refused_add() {
    let asked = key_of(&account(1));
    let named = |held: Result<_, HandleError>| to_compare(asked, held);
    assert_eq!(named(Ok(Some(account(1)))), Some(account(1)));
    assert_eq!(named(Ok(Some(account(2)))), None);
    assert_eq!(named(Ok(None)), None);
    assert_eq!(named(Err(HandleError::Closed)), None);
}

#[test]
fn the_flow_that_moves_on_keeps_no_account_of_a_refused_add() {
    on_runtime(async |shared, _events| {
        let kept = || shared.borrow().session.as_ref().expect("held").refused_add;
        let keep = || {
            let mut state = shared.borrow_mut();
            state.session.as_mut().expect("held").refused_add = Some(account(2));
        };
        keep();
        leave(&shared);
        assert_eq!(kept(), None);
        // The lock drops the session, and with it everything.
        keep();
        shut_down(&shared).await;
        assert!(shared.borrow().session.is_none());
    });
}
