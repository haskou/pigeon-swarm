// SPDX-License-Identifier: AGPL-3.0-only
//! A history with a small bound, through the model and the driver: a send is
//! refused for want of room, the history of the chat is deleted, and the same
//! text is sent again and accepted.
//!
//! The real bound cannot be made small outside the account library, so the
//! chat port is answered by a double that keeps the messages of each chat and
//! refuses a send once a chat holds its bound, as the library does.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

use super::run;
use crate::model::shell::{ComposerPhase, Full, Main, Outcome, Shell, ShellEvent, UserEvent};
use crate::port::chat::PortFuture;
use crate::port::chat::{
    AccountKey, AddFault, Added, AliasFault, CardFault, CardFound, CardText, ChatBackend,
    ChatEvent, ContactPage, ContactsCursor, DeleteFault, Delivery, Direction, FindFault, Found,
    HistoryFault, HistoryPosition, HistorySlice, Line, ListFault, LocalNameText, MessageText,
    NumberFault, PasteFault, PastedCard, SafetyNumber, SearchText, SendFault, SendOutcome, SendRef,
    StartFault, StartReport, Trust, TypedNumber,
};
use crate::port::devices::{DeviceRow, DevicesFault};
use crate::port::doubles::chat::{ChatDouble, key, sent_at, slice};
use crate::port::doubles::{ScriptedBackend, block_on, chat::contact};
use crate::port::space::{ClearFault, Fullness, KeepFault, KeepNewest, Space, SpaceFault};

/// A chat port whose chats hold at most `bound` messages each. Everything but
/// the history is answered by the plain double.
struct Bounded {
    /// The plain double, for every call that has nothing to do with room.
    plain: ChatDouble,
    /// The most messages a chat holds.
    bound: usize,
    /// The messages of each chat, oldest first.
    chats: RefCell<BTreeMap<AccountKey, Vec<String>>>,
}

impl Bounded {
    /// A port whose chat with Ada already holds `held` messages.
    fn with(bound: usize, held: usize) -> Self {
        let chats = BTreeMap::from([(
            key(1),
            (0..held).map(|number| format!("old {number}")).collect(),
        )]);
        Self {
            plain: ChatDouble::opened(),
            bound,
            chats: RefCell::new(chats),
        }
    }

    /// The messages of `account` as a page.
    fn page_of(&self, account: AccountKey) -> HistorySlice {
        let chats = self.chats.borrow();
        let lines: Vec<Line> = chats
            .get(&account)
            .map(|texts| {
                texts
                    .iter()
                    .enumerate()
                    .map(|(place, text)| {
                        crate::port::doubles::chat::line(
                            u64::try_from(place).unwrap_or(0),
                            Direction::Sent,
                            text,
                            0,
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        slice(lines)
    }

    /// How many messages `account` holds.
    fn held(&self, account: AccountKey) -> usize {
        self.chats.borrow().get(&account).map_or(0, Vec::len)
    }
}

/// A ready answer.
fn ready<T: 'static>(answer: T) -> PortFuture<T> {
    Box::pin(std::future::ready(answer))
}

impl ChatBackend for Bounded {
    fn start(&self) -> PortFuture<Result<StartReport, StartFault>> {
        self.plain.start()
    }

    fn next_event(&self) -> PortFuture<Option<ChatEvent>> {
        self.plain.next_event()
    }

    fn contacts(
        &self,
        after: Option<ContactsCursor>,
        at_least: usize,
    ) -> PortFuture<Result<ContactPage, ListFault>> {
        self.plain.contacts(after, at_least)
    }

    fn own_card(&self) -> PortFuture<Result<CardText, CardFault>> {
        self.plain.own_card()
    }

    fn search(&self, typed: &SearchText) -> PortFuture<Result<Vec<Found>, FindFault>> {
        self.plain.search(typed)
    }

    fn add_found(&self, account: AccountKey) -> PortFuture<Result<Added, AddFault>> {
        self.plain.add_found(account)
    }

    fn read_card(&self, pasted: &PastedCard) -> PortFuture<Result<CardFound, PasteFault>> {
        self.plain.read_card(pasted)
    }

    fn add_card(&self, account: AccountKey) -> PortFuture<Result<Added, AddFault>> {
        self.plain.add_card(account)
    }

    fn safety_number(&self, account: AccountKey) -> PortFuture<Result<SafetyNumber, NumberFault>> {
        self.plain.safety_number(account)
    }

    fn verify(
        &self,
        account: AccountKey,
        typed: &TypedNumber,
    ) -> PortFuture<Result<Trust, NumberFault>> {
        self.plain.verify(account, typed)
    }

    fn page(
        &self,
        account: AccountKey,
        _older: Option<HistoryPosition>,
    ) -> PortFuture<Result<HistorySlice, HistoryFault>> {
        ready(Ok(self.page_of(account)))
    }

    fn send(
        &self,
        account: AccountKey,
        text: MessageText,
    ) -> PortFuture<Result<SendOutcome, SendFault>> {
        if self.held(account) >= self.bound {
            return ready(Err(SendFault::ConversationFull));
        }
        let place = self.held(account);
        self.chats
            .borrow_mut()
            .entry(account)
            .or_default()
            .push(text.as_text().to_owned());
        let mut outcome = sent_at(1, u64::try_from(place).unwrap_or(0), text.as_text());
        outcome.slice = self.page_of(account);
        ready(Ok(outcome))
    }

    fn delivery(&self, send: SendRef) -> PortFuture<Option<Delivery>> {
        self.plain.delivery(send)
    }

    fn delete_history(&self, account: AccountKey) -> PortFuture<Result<(), ClearFault>> {
        self.chats.borrow_mut().remove(&account);
        ready(Ok(()))
    }

    fn delete_contact(&self, account: AccountKey) -> PortFuture<Result<(), DeleteFault>> {
        self.plain.delete_contact(account)
    }

    fn set_alias(
        &self,
        account: AccountKey,
        name: &LocalNameText,
    ) -> PortFuture<Result<(), AliasFault>> {
        self.plain.set_alias(account, name)
    }

    fn clear_alias(&self, account: AccountKey) -> PortFuture<Result<(), AliasFault>> {
        self.plain.clear_alias(account)
    }

    fn history_space(&self) -> PortFuture<Result<Space, SpaceFault>> {
        let held = self
            .chats
            .borrow()
            .values()
            .map(Vec::len)
            .max()
            .unwrap_or(0);
        ready(Ok(Space {
            fullness: Fullness::of(
                u64::try_from(held).unwrap_or(u64::MAX),
                u64::try_from(self.bound).unwrap_or(u64::MAX),
            ),
            keep: None,
        }))
    }

    fn set_keep(&self, keep: Option<KeepNewest>) -> PortFuture<Result<(), KeepFault>> {
        self.plain.set_keep(keep)
    }

    fn own_devices(&self) -> PortFuture<Result<Vec<DeviceRow>, DevicesFault>> {
        self.plain.own_devices()
    }

    fn lock(&self) -> PortFuture<()> {
        self.plain.lock()
    }
}

/// The shell, over the port, driven as the window does.
struct Session {
    /// The model.
    shell: RefCell<Shell>,
    /// The port.
    port: Rc<Bounded>,
}

impl Session {
    /// The chat with Ada open, over a port that holds `held` of `bound`.
    fn open(bound: usize, held: usize) -> Self {
        let mut shell = Shell::new();
        shell.link = crate::model::shell::Link::Open(crate::port::chat::LinkState::Connected);
        shell.contacts.rows = vec![contact(1, "Ada")];
        let session = Self {
            shell: RefCell::new(shell),
            port: Rc::new(Bounded::with(bound, held)),
        };
        session.press(UserEvent::ChatPressed(key(1)));
        session
    }

    /// One user event, and every call it leads to, to the end.
    #[track_caller]
    fn press(&self, event: UserEvent) {
        let outcome = self.shell.borrow_mut().apply(ShellEvent::User(event));
        let Outcome::Moved(effect) = outcome else {
            panic!("refused: {outcome:?}");
        };
        let port: Rc<dyn ChatBackend> = Rc::clone(&self.port) as Rc<dyn ChatBackend>;
        block_on(run(
            |event| self.shell.borrow_mut().apply(event),
            port,
            Rc::new(ScriptedBackend::all_good()),
            effect,
        ));
    }

    /// Sends `typed` to Ada.
    fn send(&self, typed: &str) {
        self.press(UserEvent::SendSubmitted {
            to: key(1),
            text: MessageText::new(typed.to_owned()),
        });
    }

    /// The texts of the chat with Ada the shell shows, oldest first.
    fn shown(&self) -> Vec<String> {
        let shell = self.shell.borrow();
        let Main::Conversation(chat) = &shell.main else {
            panic!("no conversation: {:?}", shell.main);
        };
        chat.lines
            .values()
            .map(|line| line.text.as_text().to_owned())
            .collect()
    }
}

#[test]
fn a_full_chat_refuses_the_send_a_deletion_makes_room_and_the_same_text_is_accepted() {
    let session = Session::open(3, 3);
    assert_eq!(session.shown(), ["old 0", "old 1", "old 2"]);

    // Full: nothing is sent, nothing is lost, the text is back in the box.
    session.send("Are you free on Thursday?");
    {
        let shell = session.shell.borrow();
        let composer = shell.composer(key(1));
        assert_eq!(composer.phase, ComposerPhase::Full(Full::Chat));
        assert_eq!(
            composer.refill.as_ref().map(MessageText::as_text),
            Some("Are you free on Thursday?")
        );
        assert!(shell.pending.is_empty());
    }
    assert_eq!(session.port.held(key(1)), 3);

    // The history of the chat is deleted, after the confirmation.
    session.press(UserEvent::EraseThisPressed);
    assert_eq!(session.port.held(key(1)), 3, "nothing is deleted before it");
    session.press(UserEvent::EraseConfirmed);
    assert_eq!(session.port.held(key(1)), 0);
    assert_eq!(session.shown(), Vec::<String>::new());
    {
        let shell = session.shell.borrow();
        let composer = shell.composer(key(1));
        assert_eq!(composer.phase, ComposerPhase::Ready);
        assert!(composer.refill.is_some(), "the text is still in the box");
    }

    // The same text is accepted now.
    session.send("Are you free on Thursday?");
    assert_eq!(session.shown(), ["Are you free on Thursday?"]);
    assert_eq!(session.port.held(key(1)), 1);
    let shell = session.shell.borrow();
    assert_eq!(shell.composer(key(1)).phase, ComposerPhase::Ready);
    assert!(shell.pending.is_empty());
}
