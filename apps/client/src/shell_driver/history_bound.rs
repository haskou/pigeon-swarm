// SPDX-License-Identifier: AGPL-3.0-only
//! A history with a small bound, through the model and the driver: a send is
//! refused for want of room, the history of the chat is deleted, and the same
//! text is sent again and accepted.
//!
//! The chat port is answered by a double with a bound: it keeps the messages
//! of each chat and refuses a send once a chat holds its bound, as the account
//! library does.

use std::cell::RefCell;
use std::rc::Rc;

use super::run;
use crate::model::shell::{ComposerPhase, Full, Main, Outcome, Shell, ShellEvent, UserEvent};
use crate::port::chat::{ChatBackend, MessageText};
use crate::port::doubles::chat::{ChatDouble, contact, key};
use crate::port::doubles::{ScriptedBackend, block_on};

/// The shell, over the port, driven as the window does.
struct Session {
    /// The model.
    shell: RefCell<Shell>,
    /// The port.
    port: Rc<ChatDouble>,
}

impl Session {
    /// The chat with Ada open, over a port that holds `held` of `bound`.
    fn open(bound: usize, held: usize) -> Self {
        let mut shell = Shell::new();
        shell.link = crate::model::shell::Link::Open(crate::port::chat::LinkState::Connected);
        shell.contacts.rows = vec![contact(1, "Ada")];
        let session = Self {
            shell: RefCell::new(shell),
            port: Rc::new(ChatDouble::bounded(bound, key(1), held)),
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
