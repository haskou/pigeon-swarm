// SPDX-License-Identifier: AGPL-3.0-only
//! The app of a removed device: what each press reads, and that nothing is
//! read before the person asks.

use super::{Outcome, Page, Pane, Removed, RemovedEffect, RemovedEvent};
use crate::model::shell::{MessageKey, Refusal};
use crate::port::chat::{
    ContactPage, ContactsCursor, Direction, HistoryFault, ListFault, StoredRequests,
};
use crate::port::doubles::chat::{at, contact, key, line, me, row, slice};
use crate::text::cut::LINES_PER_PIECE;

/// Hands `event` to `app`, which must take it, and gives the effect.
#[track_caller]
fn moved(app: &mut Removed, event: RemovedEvent) -> RemovedEffect {
    match app.apply(event) {
        Outcome::Moved(effect) => effect,
        Outcome::Refused(refusal) => panic!("refused: {refusal:?}"),
    }
}

/// Hands `event` to `app`, which must refuse it and stay as it is.
#[track_caller]
fn refused(app: &mut Removed, event: RemovedEvent) -> Refusal {
    let before = app.clone();
    match app.apply(event) {
        Outcome::Refused(refusal) => {
            assert_eq!(*app, before, "a refused event changed the state");
            refusal
        }
        Outcome::Moved(effect) => panic!("taken: {effect:?}"),
    }
}

/// The page of the contacts Ada (1) and Bruno (2), and what follows it.
fn two(more: Option<ContactsCursor>) -> ContactPage {
    ContactPage {
        rows: vec![contact(1, "Ada"), contact(2, "Bruno")],
        unreadable: 0,
        more,
    }
}

/// The stored chats once `contacts` was read.
fn reading(contacts: Result<ContactPage, ListFault>) -> Removed {
    let mut app = Removed::new();
    assert_eq!(
        moved(&mut app, RemovedEvent::ReadPressed),
        RemovedEffect::Open
    );
    let opened = RemovedEvent::Opened {
        me: Some(me("Sam Rivera", "sam")),
        requests: StoredRequests::Perhaps,
        contacts,
    };
    assert_eq!(moved(&mut app, opened), RemovedEffect::None);
    app
}

#[test]
fn it_starts_on_the_notice_and_has_read_nothing() {
    let app = Removed::default();
    assert_eq!(app.page, Page::Notice);
    assert!(!app.listed && app.me.is_none() && app.chat.is_none());
}

#[test]
fn the_chats_are_read_once_and_back_leads_to_the_notice() {
    let mut app = reading(Ok(two(None)));
    assert_eq!(app.requests, StoredRequests::Perhaps);
    assert_eq!(app.pane(), Pane::Pick);
    assert_eq!(
        moved(&mut app, RemovedEvent::BackPressed),
        RemovedEffect::None
    );
    assert_eq!(app.page, Page::Notice);
    assert_eq!(
        moved(&mut app, RemovedEvent::ReadPressed),
        RemovedEffect::None
    );
    assert_eq!(app.page, Page::Reading);
}

#[test]
fn a_press_while_the_chats_are_read_starts_no_second_read() {
    let mut app = Removed::new();
    moved(&mut app, RemovedEvent::ReadPressed);
    assert_eq!(app.pane(), Pane::Empty);
    moved(&mut app, RemovedEvent::BackPressed);
    assert_eq!(
        moved(&mut app, RemovedEvent::ReadPressed),
        RemovedEffect::None
    );
}

#[test]
fn a_list_that_could_not_be_read_claims_no_empty_device_and_is_read_again() {
    let mut app = reading(Err(ListFault::Store));
    assert_eq!(app.pane(), Pane::Empty);
    moved(&mut app, RemovedEvent::BackPressed);
    assert_eq!(
        moved(&mut app, RemovedEvent::ReadPressed),
        RemovedEffect::Open
    );
}

#[test]
fn only_a_whole_empty_list_says_that_there_is_no_chat() {
    assert_eq!(reading(Ok(ContactPage::default())).pane(), Pane::NoChats);
    let hidden = ContactPage {
        unreadable: 1,
        ..ContactPage::default()
    };
    assert_eq!(reading(Ok(hidden)).pane(), Pane::Empty);
}

#[test]
fn a_chat_opens_on_its_newest_page_and_older_pages_follow() {
    let mut app = reading(Ok(two(None)));
    let newest = RemovedEffect::LoadPage {
        with: key(1),
        older: None,
    };
    assert_eq!(moved(&mut app, RemovedEvent::ChatPressed(key(1))), newest);
    let lines = vec![line(4, Direction::Received, "hola", 1_000)];
    let page = |older, lines| RemovedEvent::PageLoaded {
        with: key(1),
        older,
        answer: Ok(slice(lines)),
    };
    moved(&mut app, page(None, lines));
    // The chat that is open is not read again.
    assert_eq!(
        moved(&mut app, RemovedEvent::ChatPressed(key(1))),
        RemovedEffect::None
    );
    assert_eq!(
        moved(&mut app, RemovedEvent::OlderPressed),
        RemovedEffect::LoadPage {
            with: key(1),
            older: Some(at(4)),
        }
    );
    assert_eq!(refused(&mut app, RemovedEvent::OlderPressed), Refusal::Busy);
    let earlier = (0..4)
        .map(|place| line(place, Direction::Sent, "antes", 500))
        .collect();
    moved(&mut app, page(Some(at(4)), earlier));
    let Pane::Chat(chat, row) = app.pane() else {
        panic!("no chat is open")
    };
    assert_eq!(row.account, key(1));
    assert_eq!(chat.lines.len(), 5);
}

#[test]
fn an_older_page_of_the_opening_before_says_nothing_about_this_one() {
    let mut app = reading(Ok(two(None)));
    let page = |older, answer| RemovedEvent::PageLoaded {
        with: key(1),
        older,
        answer,
    };
    let line = |place| slice(vec![line(place, Direction::Received, "hola", 1_000)]);
    moved(&mut app, RemovedEvent::ChatPressed(key(1)));
    moved(&mut app, page(None, Ok(line(4))));
    moved(&mut app, RemovedEvent::OlderPressed);
    moved(&mut app, RemovedEvent::ChatPressed(key(2)));
    moved(&mut app, RemovedEvent::ChatPressed(key(1)));
    for answer in [Ok(line(3)), Ok(slice(Vec::new())), Err(HistoryFault::Store)] {
        let late = page(Some(at(4)), answer);
        assert_eq!(refused(&mut app, late), Refusal::Unexpected);
        let chat = app.chat.as_ref().expect("a chat is open");
        assert!(chat.is_reading());
        assert!(chat.lines.is_empty());
        assert_eq!(chat.fault, None);
    }
}

#[test]
fn a_chat_that_could_not_be_read_is_read_again_by_its_row() {
    let mut app = reading(Ok(two(None)));
    moved(&mut app, RemovedEvent::ChatPressed(key(1)));
    let fault = RemovedEvent::PageLoaded {
        with: key(1),
        older: None,
        answer: Err(HistoryFault::Store),
    };
    moved(&mut app, fault);
    assert_eq!(
        moved(&mut app, RemovedEvent::ChatPressed(key(1))),
        RemovedEffect::LoadPage {
            with: key(1),
            older: None,
        }
    );
}

#[test]
fn a_page_of_a_chat_that_is_not_open_and_an_unknown_contact_change_nothing() {
    let mut app = reading(Ok(two(None)));
    moved(&mut app, RemovedEvent::ChatPressed(key(1)));
    moved(&mut app, RemovedEvent::ChatPressed(key(2)));
    let late = RemovedEvent::PageLoaded {
        with: key(1),
        older: None,
        answer: Ok(slice(vec![line(0, Direction::Received, "tarde", 0)])),
    };
    assert_eq!(refused(&mut app, late), Refusal::Unexpected);
    assert_eq!(
        refused(&mut app, RemovedEvent::ChatPressed(key(9))),
        Refusal::Unexpected
    );
}

#[test]
fn more_contacts_follow_the_rows_and_a_list_that_changed_is_read_again() {
    let cursor = ContactsCursor::new(7);
    let mut app = reading(Ok(two(Some(cursor))));
    assert_eq!(
        moved(&mut app, RemovedEvent::MorePressed),
        RemovedEffect::LoadMore(cursor)
    );
    assert_eq!(refused(&mut app, RemovedEvent::MorePressed), Refusal::Busy);
    assert_eq!(
        moved(&mut app, RemovedEvent::MoreLoaded(Err(ListFault::Changed))),
        RemovedEffect::LoadContacts { keep: 2 }
    );
    moved(
        &mut app,
        RemovedEvent::ContactsLoaded(Ok(two(Some(cursor)))),
    );
    moved(&mut app, RemovedEvent::MorePressed);
    let rest = ContactPage {
        rows: vec![contact(2, "Bruno"), contact(3, "Cy")],
        unreadable: 0,
        more: None,
    };
    moved(&mut app, RemovedEvent::MoreLoaded(Ok(rest)));
    let shown: Vec<_> = app.contacts.rows.iter().map(|row| row.account).collect();
    assert_eq!(shown, [key(1), key(2), key(3)]);
    assert_eq!(
        refused(&mut app, RemovedEvent::MorePressed),
        Refusal::Unexpected
    );
}

#[test]
fn lock_refuses_every_press_until_the_account_is_closed_and_keeps_nothing() {
    let mut app = reading(Ok(two(Some(ContactsCursor::new(7)))));
    moved(&mut app, RemovedEvent::ChatPressed(key(1)));
    assert_eq!(refused(&mut app, RemovedEvent::Locked), Refusal::Unexpected);
    assert_eq!(
        moved(&mut app, RemovedEvent::LockPressed),
        RemovedEffect::Lock
    );
    let locking = Removed {
        locking: true,
        ..Removed::new()
    };
    assert_eq!(app, locking);
    // A read that ends now brings nothing back.
    assert_eq!(
        refused(&mut app, RemovedEvent::ContactsLoaded(Ok(two(None)))),
        Refusal::Unexpected
    );
    assert_eq!(app, locking);
    for event in [
        RemovedEvent::ReadPressed,
        RemovedEvent::BackPressed,
        RemovedEvent::ChatPressed(key(2)),
        RemovedEvent::OlderPressed,
        RemovedEvent::MorePressed,
        RemovedEvent::MoreTextPressed(MessageKey::Stored(row(0))),
        RemovedEvent::LockPressed,
    ] {
        assert_eq!(refused(&mut app, event), Refusal::Busy);
    }
    assert_eq!(
        moved(&mut app, RemovedEvent::Locked),
        RemovedEffect::ReturnToUnlock
    );
    assert_eq!(app, Removed::new());
}

#[test]
fn a_long_message_grows_by_a_piece_and_another_press_ends_what_was_said() {
    let mut app = reading(Ok(two(None)));
    moved(&mut app, RemovedEvent::ChatPressed(key(1)));
    let text = vec!["a line"; LINES_PER_PIECE * 2].join("\n");
    let page = RemovedEvent::PageLoaded {
        with: key(1),
        older: None,
        answer: Ok(slice(vec![line(3, Direction::Received, &text, 1)])),
    };
    moved(&mut app, page);
    let long = MessageKey::Stored(row(3));
    let more = RemovedEvent::MoreTextPressed(long);
    assert_eq!(moved(&mut app, more.clone()), RemovedEffect::None);
    let completed = |app: &Removed| app.chat.as_ref().map(|chat| chat.cuts.completed(long));
    assert_eq!(completed(&app), Some(true));
    assert_eq!(refused(&mut app, more), Refusal::Unexpected);
    for other in [MessageKey::Stored(row(4)), MessageKey::Session(0)] {
        let event = RemovedEvent::MoreTextPressed(other);
        assert_eq!(refused(&mut app, event), Refusal::Unexpected);
    }
    moved(&mut app, RemovedEvent::OlderPressed);
    assert_eq!(completed(&app), Some(false));
}
