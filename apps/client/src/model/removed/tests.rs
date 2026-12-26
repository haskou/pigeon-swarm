// SPDX-License-Identifier: AGPL-3.0-only
//! The app of a removed device: what each press reads, and that nothing is
//! read before the person asks.

use std::sync::Arc;

use super::{DeletionEvent, Outcome, Page, Pane, Removed, RemovedEffect, RemovedEvent};
use crate::model::shell::{Beside, Conversation, Drawn, Mark, MessageKey, Refusal, Shell};
use crate::port::chat::{
    AccountKey, ChatPage, ContactPage, ContactsCursor, Delivery, Direction, EndedWhy, HistoryFault,
    HistoryPosition, HistorySlice, ListFault, Rest, StoredRequests,
};
use crate::port::doubles::chat::{
    at, chat_row, contact, key, line, me, own_line, row, slice, told,
};
use crate::text::cut::LINES_PER_PIECE;

mod deletion;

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

/// The answer `answer` of the read of a page that `effect` asked for.
#[track_caller]
fn answer_to(effect: &RemovedEffect, answer: Result<HistorySlice, HistoryFault>) -> RemovedEvent {
    let RemovedEffect::LoadPage(read) = *effect else {
        panic!("no read of a page: {effect:?}");
    };
    RemovedEvent::PageLoaded { read, answer }
}

/// The page that `effect` asks for: of whose chat, and before which place.
#[track_caller]
fn page_asked(effect: &RemovedEffect) -> (AccountKey, Option<HistoryPosition>) {
    let RemovedEffect::LoadPage(read) = effect else {
        panic!("no read of a page: {effect:?}");
    };
    (read.with, read.older)
}

/// The page of the contacts Ada (1) and Bruno (2), and what follows it.
fn two(more: Option<ContactsCursor>) -> ContactPage {
    ContactPage {
        rows: vec![contact(1, "Ada"), contact(2, "Bruno")],
        unreadable: 0,
        more,
    }
}

/// The stored contacts once `contacts` was read, with no message in any chat.
fn reading(contacts: Result<ContactPage, ListFault>) -> Removed {
    reading_with(Ok(ChatPage::default()), contacts)
}

/// The stored chats once `chats` and `contacts` were read.
fn reading_with(
    chats: Result<ChatPage, ListFault>,
    contacts: Result<ContactPage, ListFault>,
) -> Removed {
    let mut app = Removed::new();
    assert_eq!(
        moved(&mut app, RemovedEvent::ReadPressed),
        RemovedEffect::Open
    );
    let opened = RemovedEvent::Opened {
        me: Some(me("Sam Rivera", "sam")),
        names: Arc::default(),
        requests: StoredRequests::Perhaps,
        chats,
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
    let newest = moved(&mut app, RemovedEvent::ChatPressed(key(1)));
    assert_eq!(page_asked(&newest), (key(1), None));
    let lines = vec![line(4, Direction::Received, "hola", 1_000)];
    moved(&mut app, answer_to(&newest, Ok(slice(lines))));
    // The chat that is open is not read again.
    assert_eq!(
        moved(&mut app, RemovedEvent::ChatPressed(key(1))),
        RemovedEffect::None
    );
    let older = moved(&mut app, RemovedEvent::OlderPressed);
    assert_eq!(page_asked(&older), (key(1), Some(at(4))));
    assert_eq!(refused(&mut app, RemovedEvent::OlderPressed), Refusal::Busy);
    let earlier = (0..4)
        .map(|place| line(place, Direction::Sent, "antes", 500))
        .collect();
    moved(&mut app, answer_to(&older, Ok(slice(earlier))));
    let Pane::Chat(chat, row) = app.pane() else {
        panic!("no chat is open")
    };
    assert_eq!(row.account, key(1));
    assert_eq!(chat.lines.len(), 5);
}

#[test]
fn an_older_page_of_the_opening_before_says_nothing_about_this_one() {
    let mut app = reading(Ok(two(None)));
    let line = |place| slice(vec![line(place, Direction::Received, "hola", 1_000)]);
    let newest = moved(&mut app, RemovedEvent::ChatPressed(key(1)));
    moved(&mut app, answer_to(&newest, Ok(line(4))));
    let older = moved(&mut app, RemovedEvent::OlderPressed);
    moved(&mut app, RemovedEvent::ChatPressed(key(2)));
    moved(&mut app, RemovedEvent::ChatPressed(key(1)));
    for answer in [Ok(line(3)), Ok(slice(Vec::new())), Err(HistoryFault::Store)] {
        let late = answer_to(&older, answer);
        assert_eq!(refused(&mut app, late), Refusal::Unexpected);
        let chat = app.chat.as_ref().expect("a chat is open");
        assert!(chat.is_reading());
        assert!(chat.lines.is_empty());
        assert_eq!(chat.fault(), None);
    }
}

#[test]
fn a_chat_that_could_not_be_read_is_read_again_by_its_row() {
    let mut app = reading(Ok(two(None)));
    let read = moved(&mut app, RemovedEvent::ChatPressed(key(1)));
    moved(&mut app, answer_to(&read, Err(HistoryFault::Store)));
    let again = moved(&mut app, RemovedEvent::ChatPressed(key(1)));
    assert_eq!(page_asked(&again), (key(1), None));
}

#[test]
fn a_page_of_a_chat_that_is_not_open_and_an_unknown_contact_change_nothing() {
    let mut app = reading(Ok(two(None)));
    let read = moved(&mut app, RemovedEvent::ChatPressed(key(1)));
    moved(&mut app, RemovedEvent::ChatPressed(key(2)));
    let lines = vec![line(0, Direction::Received, "tarde", 0)];
    let late = answer_to(&read, Ok(slice(lines)));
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
    // No part of a deletion starts or ends in between.
    for event in [
        DeletionEvent::OfferPressed,
        DeletionEvent::WaitOver,
        DeletionEvent::Confirmed { typed: true },
        DeletionEvent::Answered(Ok(())),
    ] {
        assert_eq!(
            refused(&mut app, RemovedEvent::Deletion(event)),
            Refusal::Unexpected
        );
        assert_eq!(app, locking);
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
    let read = moved(&mut app, RemovedEvent::ChatPressed(key(1)));
    let text = vec!["a line"; LINES_PER_PIECE * 2].join("\n");
    let lines = vec![line(3, Direction::Received, &text, 1)];
    moved(&mut app, answer_to(&read, Ok(slice(lines))));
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

/// The page of the chats with the contacts of `bytes`, and what follows it.
fn chats(bytes: &[u8], more: Option<ContactsCursor>) -> ChatPage {
    let row = |byte: &u8| chat_row(contact(*byte, "x"), Direction::Received, "hola", 1_000);
    ChatPage {
        rows: bytes.iter().map(row).collect(),
        unreadable: 0,
        more,
        unsent: Vec::new(),
    }
}

/// The accounts of the side column, in its order, with whether each has a last
/// message.
fn column(app: &Removed) -> Vec<(crate::port::chat::AccountKey, bool)> {
    app.column()
        .rows
        .iter()
        .map(|row| (row.contact.account, row.last.is_some()))
        .collect()
}

#[test]
fn the_chats_come_first_by_their_last_message_and_then_the_contacts_with_none() {
    let app = reading_with(Ok(chats(&[2], None)), Ok(two(None)));
    assert_eq!(column(&app), [(key(2), true), (key(1), false)]);
    assert!(app.column().known);
}

#[test]
fn more_reads_the_chats_to_their_end_and_then_the_contacts() {
    let (chat_cursor, cursor) = (ContactsCursor::new(3), ContactsCursor::new(7));
    let mut app = reading_with(Ok(chats(&[2], Some(chat_cursor))), Ok(two(Some(cursor))));
    // A contact is not known to have no message before every chat was read.
    assert_eq!(column(&app), [(key(2), true)]);
    assert_eq!(
        moved(&mut app, RemovedEvent::MorePressed),
        RemovedEffect::LoadMoreChats(chat_cursor)
    );
    assert!(app.column().loading);
    assert_eq!(refused(&mut app, RemovedEvent::MorePressed), Refusal::Busy);
    assert_eq!(
        moved(
            &mut app,
            RemovedEvent::MoreChatsLoaded(Err(ListFault::Changed))
        ),
        RemovedEffect::LoadChats { keep: 1 }
    );
    let again = RemovedEvent::ChatsLoaded(Ok(chats(&[2], Some(chat_cursor))));
    moved(&mut app, again);
    moved(&mut app, RemovedEvent::MorePressed);
    let rest = RemovedEvent::MoreChatsLoaded(Ok(chats(&[2, 3], None)));
    moved(&mut app, rest);
    assert_eq!(
        column(&app),
        [(key(2), true), (key(3), true), (key(1), false)]
    );
    assert_eq!(
        moved(&mut app, RemovedEvent::MorePressed),
        RemovedEffect::LoadMore(cursor)
    );
}

#[test]
fn a_chat_with_only_a_message_that_was_not_sent_has_a_row_and_opens() {
    let mut page = chats(&[2], None);
    page.unsent = vec![contact(1, "Ada"), contact(2, "Bruno")];
    let mut app = reading_with(Ok(page), Ok(two(None)));
    assert_eq!(column(&app), [(key(1), false), (key(2), true)]);
    assert!(app.column().rows.iter().all(|row| row.unsent));
    moved(&mut app, RemovedEvent::ChatPressed(key(1)));
    assert!(matches!(app.pane(), Pane::Chat(_, row) if row.account == key(1)));
}

#[test]
fn a_chat_opens_from_its_row_before_its_contact_was_read() {
    let mut app = reading_with(Ok(chats(&[9], None)), Ok(two(None)));
    moved(&mut app, RemovedEvent::ChatPressed(key(9)));
    assert!(matches!(app.pane(), Pane::Chat(_, row) if row.account == key(9)));
}

#[test]
fn chats_that_could_not_be_read_claim_no_empty_device_and_are_read_again() {
    let mut app = reading_with(Err(ListFault::Store), Ok(ContactPage::default()));
    assert_eq!(app.pane(), Pane::Empty);
    assert!(app.column().chats_fault.is_some());
    moved(&mut app, RemovedEvent::BackPressed);
    assert_eq!(
        moved(&mut app, RemovedEvent::ReadPressed),
        RemovedEffect::Open
    );
}

#[test]
fn an_own_message_says_what_a_device_that_never_sends_knows_of_it() {
    let unconfirmed = Delivery::Unconfirmed(Some(EndedWhy::Expired));
    for (stored, said) in [
        // Nobody can say whether a node has a copy of one that still waits.
        (Delivery::Waiting, Delivery::NotKnown),
        (Delivery::Paused, Delivery::NotKnown),
        (
            Delivery::Partly(Rest::Waiting),
            Delivery::Partly(Rest::Lost),
        ),
        (Delivery::Partly(Rest::Paused), Delivery::Partly(Rest::Lost)),
        (Delivery::Sent, Delivery::Sent),
        (
            Delivery::Partly(Rest::NoAnswer),
            Delivery::Partly(Rest::NoAnswer),
        ),
        (Delivery::Partly(Rest::Lost), Delivery::Partly(Rest::Lost)),
        (Delivery::NoAnswer, Delivery::NoAnswer),
        (Delivery::NotKnown, Delivery::NotKnown),
        (Delivery::NotDelivered, Delivery::NotDelivered),
        (unconfirmed, unconfirmed),
    ] {
        let mut page = chats(&[1], None);
        page.rows[0].last.delivery = Some(stored);
        let mut app = reading_with(Ok(page), Ok(two(None)));
        let last = app.column().rows[0].last.clone();
        let in_the_list = last.and_then(|last| last.delivery);
        assert_eq!(in_the_list, Some(said), "{stored:?}");
        // The same message in the chat, and on a device that sends.
        let line = own_line(0, "hola", told(1, stored));
        let mut chat = Conversation::new(key(1));
        chat.lines_mut().insert(line.at, line);
        app.chat = Some(chat.clone());
        let mark = |drawn: Vec<Drawn<'_>>| drawn[0].mark;
        assert_eq!(mark(app.drawn()), Some(Mark::Under(said)), "{stored:?}");
        let active = Shell::new();
        assert_eq!(
            mark(active.drawn(&chat)),
            Some(Mark::Under(stored)),
            "{stored:?}"
        );
    }
}

#[test]
fn a_removed_device_says_that_a_text_is_below_and_offers_no_second_send() {
    for lost in [
        Delivery::NotDelivered,
        Delivery::Unconfirmed(None),
        Delivery::NoAnswer,
    ] {
        let mut app = reading_with(Ok(chats(&[1], None)), Ok(two(None)));
        let mut chat = Conversation::new(key(1));
        for line in [
            own_line(0, "hola", told(1, lost)),
            own_line(1, "hola", told(1, lost)),
            own_line(2, "adiós", told(1, Delivery::Waiting)),
        ] {
            chat.lines_mut().insert(line.at, line);
        }
        app.chat = Some(chat);
        let said: Vec<_> = app.drawn().iter().map(|one| one.beside).collect();
        let expected = [Beside::SameTextBelow, Beside::Nothing, Beside::Nothing];
        assert_eq!(said, expected, "{lost:?}");
        assert!(app.drawn().iter().all(|one| one.no_retry), "{lost:?}");
    }
}

#[test]
fn a_late_page_of_the_opening_before_leaves_the_second_read_waiting() {
    let page = |place| slice(vec![line(place, Direction::Received, "hola", 1_000)]);
    // The newest page of the chat opened again waits, or an older one.
    for older in [false, true] {
        for late in [Ok(page(3)), Err(HistoryFault::Damaged)] {
            let mut app = reading(Ok(two(None)));
            let read = |app: &mut Removed| {
                let newest = moved(app, RemovedEvent::ChatPressed(key(1)));
                if !older {
                    return newest;
                }
                moved(app, answer_to(&newest, Ok(page(4))));
                moved(app, RemovedEvent::OlderPressed)
            };
            let first = read(&mut app);
            moved(&mut app, RemovedEvent::ChatPressed(key(2)));
            let second = read(&mut app);
            let refusal = refused(&mut app, answer_to(&first, late));
            assert_eq!(refusal, Refusal::Unexpected);
            let chat = app.chat.as_ref().expect("a chat is open");
            assert_eq!((chat.reads_newest(), chat.reads_older()), (!older, older));
            assert_eq!(chat.fault(), None);
            assert_eq!(chat.lines.len(), usize::from(older));

            moved(&mut app, answer_to(&second, Ok(page(2))));
            let chat = app.chat.as_ref().expect("a chat is open");
            assert!(!chat.reads_newest() && !chat.reads_older());
            assert_eq!(chat.lines.len(), 1 + usize::from(older));
        }
    }
}
