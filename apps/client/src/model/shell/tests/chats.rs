// SPDX-License-Identifier: AGPL-3.0-only
//! The chats of the side column: their order, the contacts with no message
//! after them, and what makes the shell read them again.

use std::cell::Cell;
use std::cmp::Ordering;

use super::{enter, moved, op, page_asked, page_comes, port, refused, report, user};
use crate::model::shell::chats::left_out;
use crate::model::shell::{
    Gate, Main, PortAnswer, Refusal, Shell, ShellEffect, ShellEvent, UserEvent,
};
use crate::port::chat::{
    ChatEvent, ChatPage, ChatRowLine, ContactPage, ContactsCursor, Delivery, Direction, ListFault,
    MessageText, RequestList, StartReport, Trust,
};
use crate::port::doubles::chat::{
    chat_row, contact, key, line, own_devices, row, sent_at, slice, told,
};
use crate::port::space::ClearFault;

/// The names of the people of the tests, by the byte of their key.
fn name(byte: u8) -> &'static str {
    ["Ada", "Bruno", "Chen", "Dana"][usize::from(byte) - 1]
}

/// The chat with `byte`, whose newest message, `text`, was received.
fn heard(byte: u8, text: &str) -> ChatRowLine {
    chat_row(contact(byte, name(byte)), Direction::Received, text, 1_000)
}

/// The chat with `byte`, whose newest message, `text`, is an own one.
fn wrote(byte: u8, text: &str) -> ChatRowLine {
    chat_row(contact(byte, name(byte)), Direction::Sent, text, 1_000)
}

/// The whole list of `rows`.
fn page(rows: Vec<ChatRowLine>) -> ChatPage {
    ChatPage {
        rows,
        ..ChatPage::default()
    }
}

/// The contacts Ada, Bruno and Chen.
fn three() -> ContactPage {
    ContactPage {
        rows: vec![contact(1, "Ada"), contact(2, "Bruno"), contact(3, "Chen")],
        ..ContactPage::default()
    }
}

/// The shell of an account that opened with Ada, Bruno and Chen, `chats` and no
/// message request.
fn opened(chats: Result<ChatPage, ListFault>) -> Shell {
    let mut shell = Shell::new();
    let report = StartReport {
        contacts: three(),
        chats: chats.map(Box::new),
        ..report()
    };
    assert_eq!(
        moved(&mut shell, port(PortAnswer::Started(Ok(report)))),
        ShellEffect::LoadRequests { op: op(0) }
    );
    let requests = PortAnswer::RequestsLoaded {
        op: op(0),
        answer: Ok(RequestList::default()),
    };
    assert_eq!(moved(&mut shell, port(requests)), ShellEffect::None);
    shell
}

/// The rows of the column, top first: the name, and the newest message.
fn column(shell: &Shell) -> Vec<(String, Option<String>)> {
    shell
        .column()
        .rows
        .into_iter()
        .map(|row| {
            (
                row.contact.name.text().to_owned(),
                row.last.map(|last| last.preview.as_text().to_owned()),
            )
        })
        .collect()
}

/// The rows `rows` as [`column`] gives them.
fn rows(rows: &[(&str, Option<&str>)]) -> Vec<(String, Option<String>)> {
    rows.iter()
        .map(|(name, last)| ((*name).to_owned(), last.map(str::to_owned)))
        .collect()
}

fn loaded(answer: Result<ChatPage, ListFault>) -> ShellEvent {
    port(PortAnswer::ChatsLoaded(answer))
}

fn received(byte: u8) -> ShellEvent {
    ShellEvent::Runtime(ChatEvent::Received { from: key(byte) })
}

/// Whether the column shows `text` as the newest message of a chat.
fn shows(shell: &Shell, text: &str) -> bool {
    column(shell)
        .iter()
        .any(|(_, last)| last.as_deref() == Some(text))
}

/// The read of the whole list again.
const READ_ALL: ShellEffect = ShellEffect::LoadChats { keep: usize::MAX };

#[test]
fn the_chats_are_listed_newest_first() {
    let shell = opened(Ok(page(vec![
        heard(3, "third"),
        wrote(1, "second"),
        heard(2, "first"),
    ])));
    assert_eq!(
        column(&shell),
        rows(&[
            ("Chen", Some("third")),
            ("Ada", Some("second")),
            ("Bruno", Some("first")),
        ])
    );
    assert!(!shell.column().more);
}

#[test]
fn a_contact_with_no_message_is_still_listed() {
    let mut shell = opened(Ok(page(vec![heard(3, "hi")])));
    // After the chats, in the order of the contacts, with no preview.
    assert_eq!(
        column(&shell),
        rows(&[("Chen", Some("hi")), ("Ada", None), ("Bruno", None)])
    );
    // A press opens the chat, which is empty.
    assert_eq!(
        page_asked(&moved(&mut shell, user(UserEvent::ChatPressed(key(2))))),
        (key(2), None)
    );
    page_comes(&mut shell, None, Ok(slice(Vec::new())));
    let Main::Conversation(chat) = &shell.main else {
        panic!("no chat: {:?}", shell.main);
    };
    assert_eq!(chat.with, key(2));
    assert!(chat.lines.is_empty() && !chat.reads_newest());
}

#[test]
fn a_received_message_moves_its_chat_to_the_top() {
    let mut shell = opened(Ok(page(vec![heard(3, "old"), wrote(1, "older")])));
    assert_eq!(moved(&mut shell, received(1)), READ_ALL);
    let next = page(vec![heard(1, "new"), heard(3, "old")]);
    assert_eq!(moved(&mut shell, loaded(Ok(next))), ShellEffect::None);
    assert_eq!(
        column(&shell),
        rows(&[("Ada", Some("new")), ("Chen", Some("old")), ("Bruno", None)])
    );
}

#[test]
fn a_message_of_the_open_chat_reads_its_page_and_then_the_chats() {
    let mut shell = opened(Ok(page(vec![heard(1, "old")])));
    moved(&mut shell, user(UserEvent::ChatPressed(key(1))));
    let old = line(0, Direction::Received, "old", 1);
    page_comes(&mut shell, None, Ok(slice(vec![old.clone()])));
    assert_eq!(page_asked(&moved(&mut shell, received(1))), (key(1), None));
    let new = line(1, Direction::Received, "new", 2);
    let effect = page_comes(&mut shell, None, Ok(slice(vec![old, new])));
    assert_eq!(effect, READ_ALL);
    assert!(shell.chats.loading && !shell.chats.due);
}

#[test]
fn a_sent_message_reads_the_chats_again() {
    let mut shell = opened(Ok(page(Vec::new())));
    moved(&mut shell, user(UserEvent::ChatPressed(key(2))));
    page_comes(&mut shell, None, Ok(slice(Vec::new())));
    let effect = enter(
        &mut shell,
        user(UserEvent::SendSubmitted {
            to: key(2),
            text: MessageText::new("hola".to_owned()),
        }),
    );
    let ShellEffect::Send { to, ticket, .. } = effect else {
        panic!("no send: {effect:?}");
    };
    assert_eq!(
        moved(
            &mut shell,
            port(PortAnswer::Sent {
                to,
                ticket,
                answer: Ok(sent_at(0, "hola")),
            })
        ),
        ShellEffect::LoadChats { keep: 0 }
    );
    moved(&mut shell, loaded(Ok(page(vec![wrote(2, "hola")]))));
    assert_eq!(
        column(&shell),
        rows(&[("Bruno", Some("hola")), ("Ada", None), ("Chen", None)])
    );
}

#[test]
fn a_new_delivery_state_reads_the_chats_only_when_the_newest_message_is_an_own_one() {
    let mut shell = opened(Ok(page(vec![wrote(1, "mine"), heard(2, "yours")])));
    let changed = |byte| {
        ShellEvent::Runtime(ChatEvent::Delivery {
            with: key(byte),
            row: row(0),
            told: told(1, Delivery::NoAnswer),
        })
    };
    assert_eq!(moved(&mut shell, changed(2)), ShellEffect::None);
    assert_eq!(moved(&mut shell, changed(3)), ShellEffect::None);
    assert_eq!(moved(&mut shell, changed(1)), READ_ALL);
}

/// The shell with two chats read and a page of chats behind them, and a page
/// of contacts behind the three read.
fn with_more_chats() -> Shell {
    let mut shell = opened(Ok(ChatPage {
        rows: vec![heard(3, "third"), heard(1, "second")],
        unreadable: 0,
        more: Some(ContactsCursor::new(7)),
        unsent: Vec::new(),
    }));
    shell.contacts.more = Some(ContactsCursor::new(2));
    shell
}

#[test]
fn the_contacts_with_no_message_show_once_the_chats_are_read_to_their_end() {
    let mut shell = with_more_chats();
    // Bruno can have a chat on the next page: he does not show yet.
    assert_eq!(
        column(&shell),
        rows(&[("Chen", Some("third")), ("Ada", Some("second"))])
    );
    assert!(shell.column().more);
    // "Show more" reads the chats first.
    assert_eq!(
        moved(&mut shell, user(UserEvent::MoreContactsPressed)),
        ShellEffect::LoadMoreChats(ContactsCursor::new(7))
    );
    assert!(shell.column().loading);
    assert_eq!(
        refused(&mut shell, user(UserEvent::MoreContactsPressed)),
        Refusal::Busy
    );
    let last = page(vec![heard(1, "second"), heard(4, "first")]);
    assert_eq!(
        moved(&mut shell, port(PortAnswer::MoreChatsLoaded(Ok(last)))),
        ShellEffect::None
    );
    // A row shown already is not shown twice, and Bruno shows now.
    assert_eq!(
        column(&shell),
        rows(&[
            ("Chen", Some("third")),
            ("Ada", Some("second")),
            ("Dana", Some("first")),
            ("Bruno", None),
        ])
    );
    // Then it reads the contacts.
    assert!(shell.column().more && !shell.column().loading);
    assert_eq!(
        moved(&mut shell, user(UserEvent::MoreContactsPressed)),
        ShellEffect::LoadMoreContacts(ContactsCursor::new(2))
    );
    assert!(shell.column().loading);
}

#[test]
fn a_changed_list_is_read_again() {
    let mut shell = with_more_chats();
    moved(&mut shell, user(UserEvent::MoreContactsPressed));
    // The rows stay, and as many are read as the person has scrolled to.
    assert_eq!(
        moved(
            &mut shell,
            port(PortAnswer::MoreChatsLoaded(Err(ListFault::Changed)))
        ),
        ShellEffect::LoadChats { keep: 2 }
    );
    assert_eq!(shell.chats.rows.len(), 2);
    assert!(!shell.column().loading);
    assert_eq!(shell.chats.fault, None);
}

#[test]
fn a_read_that_something_overtook_is_dropped_and_the_chats_are_read_again() {
    let mut shell = opened(Ok(page(vec![heard(1, "first")])));
    assert_eq!(moved(&mut shell, received(1)), READ_ALL);
    // One read runs at a time.
    assert_eq!(moved(&mut shell, received(2)), ShellEffect::None);
    let stale = page(vec![heard(1, "second")]);
    assert_eq!(moved(&mut shell, loaded(Ok(stale))), READ_ALL);
    assert_eq!(shell.chats.rows, [heard(1, "first")]);

    // The page after the rows is dropped the same way.
    let mut shell = with_more_chats();
    moved(&mut shell, user(UserEvent::MoreContactsPressed));
    assert_eq!(moved(&mut shell, received(3)), ShellEffect::None);
    let late = page(vec![heard(2, "late")]);
    assert_eq!(
        moved(&mut shell, port(PortAnswer::MoreChatsLoaded(Ok(late)))),
        ShellEffect::LoadChats { keep: 2 }
    );
    assert_eq!(shell.chats.rows.len(), 2);
}

#[test]
fn chats_that_could_not_be_read_keep_their_rows_and_the_next_read_clears_the_fault() {
    for fault in [ListFault::Store, ListFault::Closed, ListFault::Unclassified] {
        let mut shell = with_more_chats();
        moved(&mut shell, received(3));
        moved(&mut shell, loaded(Err(fault)));
        assert_eq!(shell.chats.rows.len(), 2);
        assert_eq!(shell.column().chats_fault, Some(fault));
        moved(&mut shell, user(UserEvent::MoreContactsPressed));
        let failed = port(PortAnswer::MoreChatsLoaded(Err(fault)));
        assert_eq!(moved(&mut shell, failed), ShellEffect::None);
        assert_eq!(shell.chats.more, Some(ContactsCursor::new(7)));
        moved(&mut shell, received(3));
        moved(&mut shell, loaded(Ok(page(vec![heard(3, "third")]))));
        assert_eq!(shell.column().chats_fault, None);
    }
}

#[test]
fn chats_that_cannot_be_read_do_not_keep_the_account_from_opening() {
    let shell = opened(Err(ListFault::Unclassified));
    assert_eq!(
        column(&shell),
        rows(&[("Ada", None), ("Bruno", None), ("Chen", None)])
    );
    assert_eq!(shell.column().chats_fault, Some(ListFault::Unclassified));
}

#[test]
fn a_read_of_the_contacts_is_followed_by_one_of_the_chats() {
    // A new name or a new trust is in both lists.
    let mut shell = opened(Ok(page(vec![heard(1, "hi")])));
    let read = port(PortAnswer::ContactsLoaded(Ok(three())));
    assert_eq!(moved(&mut shell, read), READ_ALL);
    let failed = port(PortAnswer::ContactsLoaded(Err(ListFault::Store)));
    moved(&mut shell, loaded(Ok(page(vec![heard(1, "hi")]))));
    assert_eq!(moved(&mut shell, failed), READ_ALL);
}

#[test]
fn a_new_trust_shows_in_the_chat_and_in_the_contacts_at_once() {
    let mut shell = opened(Ok(page(vec![heard(1, "hi")])));
    let effect = moved(
        &mut shell,
        port(PortAnswer::Verified {
            op: op(9),
            account: key(1),
            answer: Ok(Trust::Verified),
        }),
    );
    assert!(matches!(effect, ShellEffect::LoadContacts { .. }));
    assert_eq!(shell.chats.rows[0].contact.trust, Trust::Verified);
    assert_eq!(shell.contacts.rows[0].trust, Trust::Verified);
}

/// Deletes the history of the open chat with `byte`; the effect of the answer.
fn erased(shell: &mut Shell, byte: u8, answer: Result<(), ClearFault>) -> ShellEffect {
    moved(shell, user(UserEvent::EraseThisPressed));
    let ShellEffect::DeleteHistory { op, with } = moved(shell, user(UserEvent::EraseConfirmed))
    else {
        panic!("nothing is deleted");
    };
    assert_eq!(with, key(byte));
    moved(shell, port(PortAnswer::HistoryDeleted { op, with, answer }))
}

#[test]
fn an_erased_history_leaves_the_contact_in_the_list_with_no_message() {
    // Dana has a chat and is on a page of the contacts not read.
    let mut shell = opened(Ok(page(vec![heard(4, "secret"), heard(1, "hi")])));
    shell.contacts.more = Some(ContactsCursor::new(2));
    moved(&mut shell, user(UserEvent::ChatPressed(key(4))));
    page_comes(&mut shell, None, Ok(slice(Vec::new())));
    assert_eq!(page_asked(&erased(&mut shell, 4, Ok(()))), (key(4), None));
    // The deleted text leaves the column with the answer, before any read.
    assert!(!shows(&shell, "secret") && shows(&shell, "hi"));
    // The calls of the opened chat end before the chats are read.
    let mut effect = page_comes(&mut shell, None, Ok(slice(Vec::new())));
    if let ShellEffect::LoadDevices { op } = effect {
        let answer = Ok(own_devices(Vec::new()));
        effect = moved(&mut shell, port(PortAnswer::DevicesLoaded { op, answer }));
    }
    assert_eq!(effect, READ_ALL);
    moved(&mut shell, loaded(Ok(page(vec![heard(1, "hi")]))));
    assert_eq!(
        column(&shell),
        rows(&[
            ("Ada", Some("hi")),
            ("Bruno", None),
            ("Chen", None),
            ("Dana", None),
        ])
    );
    assert!(matches!(&shell.main, Main::Conversation(chat) if chat.with == key(4)));
    // Read again, the contacts still do not reach her: her chat stays open.
    let first = ContactPage {
        more: Some(ContactsCursor::new(3)),
        ..three()
    };
    moved(&mut shell, port(PortAnswer::ContactsLoaded(Ok(first))));
    assert!(matches!(&shell.main, Main::Conversation(chat) if chat.with == key(4)));
    assert!(shell.holds(key(4)));
}

#[test]
fn the_text_of_an_erased_history_stays_gone_when_the_chats_cannot_be_read() {
    let mut shell = opened(Ok(page(vec![heard(1, "secret"), heard(2, "hi")])));
    // From the details no page is read, so the chats are read at once.
    moved(&mut shell, user(UserEvent::ContactPressed(key(1))));
    assert_eq!(erased(&mut shell, 1, Ok(())), READ_ALL);
    moved(&mut shell, loaded(Err(ListFault::Store)));
    assert_eq!(
        column(&shell),
        rows(&[("Bruno", Some("hi")), ("Ada", None), ("Chen", None)])
    );
}

#[test]
fn a_history_that_was_not_erased_keeps_its_row() {
    let mut shell = opened(Ok(page(vec![heard(1, "kept")])));
    moved(&mut shell, user(UserEvent::ContactPressed(key(1))));
    erased(&mut shell, 1, Err(ClearFault::Store));
    assert!(shows(&shell, "kept"));
}

#[test]
fn a_changed_key_read_with_the_contacts_shows_in_the_chat_when_the_chats_cannot_be_read() {
    let mut ada = contact(1, "Ada");
    ada.trust = Trust::KeysChangedVerified;
    let read = || ContactPage {
        rows: vec![ada.clone()],
        ..ContactPage::default()
    };
    // With the first page of the contacts, and with a later one.
    for later in [false, true] {
        let mut shell = opened(Ok(page(vec![heard(1, "hi")])));
        moved(&mut shell, user(UserEvent::ChatPressed(key(1))));
        page_comes(&mut shell, None, Ok(slice(Vec::new())));
        let gate = |shell: &Shell| {
            let Main::Conversation(chat) = &shell.main else {
                panic!("no chat: {:?}", shell.main);
            };
            chat.gate(shell.row(key(1)).expect("the row of the chat"))
        };
        assert_eq!(gate(&shell), Gate::Open);
        if later {
            shell.contacts.rows.retain(|row| row.account != key(1));
            shell.contacts.more = Some(ContactsCursor::new(2));
            moved(&mut shell, user(UserEvent::MoreContactsPressed));
            moved(&mut shell, port(PortAnswer::MoreContactsLoaded(Ok(read()))));
            moved(&mut shell, received(2));
        } else {
            moved(&mut shell, port(PortAnswer::ContactsLoaded(Ok(read()))));
        }
        moved(&mut shell, loaded(Err(ListFault::Store)));
        assert_eq!(shell.chats.fault, Some(ListFault::Store));
        assert_eq!(
            shell.row(key(1)).map(|row| row.trust),
            Some(Trust::KeysChangedVerified),
            "later: {later}"
        );
        assert_eq!(gate(&shell), Gate::Paused);
        assert!(shows(&shell, "hi"));
    }
}

#[test]
fn a_deleted_contact_leaves_the_list_at_once_and_no_read_that_ran_brings_it_back() {
    let mut shell = opened(Ok(page(vec![heard(1, "secret"), heard(2, "hi")])));
    moved(&mut shell, user(UserEvent::ContactPressed(key(1))));
    moved(&mut shell, user(UserEvent::DeletePressed));
    let ShellEffect::DeleteContact { op, with } =
        moved(&mut shell, user(UserEvent::DeleteConfirmed))
    else {
        panic!("nothing is deleted");
    };
    // A read of the chats starts before the deletion answers.
    assert_eq!(moved(&mut shell, received(2)), READ_ALL);
    let answer = Ok(());
    let effect = moved(
        &mut shell,
        port(PortAnswer::ContactDeleted { op, with, answer }),
    );
    assert!(matches!(effect, ShellEffect::LoadContacts { .. }));
    let left = [("Bruno", Some("hi")), ("Chen", None)];
    assert_eq!(column(&shell), rows(&left));
    assert_eq!(shell.main, Main::Home);
    let stale = page(vec![heard(1, "secret"), heard(2, "hi")]);
    assert_eq!(moved(&mut shell, loaded(Ok(stale))), READ_ALL);
    assert_eq!(column(&shell), rows(&left));
}

#[test]
fn a_contact_that_is_in_neither_whole_list_is_gone() {
    let mut shell = opened(Ok(page(vec![heard(4, "hi")])));
    moved(&mut shell, user(UserEvent::ChatPressed(key(4))));
    moved(&mut shell, received(1));
    moved(&mut shell, loaded(Ok(page(Vec::new()))));
    assert_eq!(shell.main, Main::Home);
}

#[test]
fn a_shell_that_is_being_locked_reads_no_chats() {
    let mut shell = opened(Ok(page(vec![heard(1, "hi")])));
    assert_eq!(
        moved(&mut shell, user(UserEvent::LockPressed)),
        ShellEffect::Lock
    );
    assert_eq!(refused(&mut shell, received(1)), Refusal::Unexpected);
    moved(&mut shell, port(PortAnswer::Locked));
    assert_eq!(column(&shell), rows(&[]));
}

#[test]
fn a_chat_with_a_send_of_unknown_place_does_not_say_that_its_message_may_be_lost() {
    for lost in [Delivery::NotDelivered, Delivery::Unconfirmed(None)] {
        says_that_it_waits_while_the_send_runs(lost);
    }
}

/// Checks that the chat whose newest message is `failed` says that it waits while
/// a send of unknown place runs, and `failed` before and after it.
#[track_caller]
fn says_that_it_waits_while_the_send_runs(failed: Delivery) {
    let stored = |state| {
        let mut row = wrote(1, "hola");
        row.last.delivery = Some(state);
        page(vec![row])
    };
    let said = |shell: &Shell| {
        let last = shell.column().rows[0].last.clone();
        last.and_then(|last| last.delivery)
    };
    let mut shell = opened(Ok(stored(failed)));
    // The control: no send runs.
    assert_eq!(said(&shell), Some(failed));
    // The person sends before the first page of the chat came.
    moved(&mut shell, user(UserEvent::ChatPressed(key(1))));
    let effect = enter(
        &mut shell,
        user(UserEvent::SendSubmitted {
            to: key(1),
            text: MessageText::new("hola".to_owned()),
        }),
    );
    let ShellEffect::Send { ticket, .. } = effect else {
        panic!("no send: {effect:?}");
    };
    assert_eq!(said(&shell), Some(Delivery::Waiting));
    // The answer came: the row says what the library says.
    let outcome = sent_at(0, "hola");
    moved(
        &mut shell,
        port(PortAnswer::Sent {
            to: key(1),
            ticket,
            answer: Ok(outcome),
        }),
    );
    assert_eq!(said(&shell), Some(failed));
}

/// A key that counts how often two of them are compared.
#[derive(Clone, Copy)]
struct Counted<'a> {
    key: usize,
    compared: &'a Cell<usize>,
}

impl Ord for Counted<'_> {
    fn cmp(&self, other: &Self) -> Ordering {
        self.compared.set(self.compared.get() + 1);
        self.key.cmp(&other.key)
    }
}

impl PartialOrd for Counted<'_> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for Counted<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for Counted<'_> {}

/// How many comparisons find the contacts with no chat among `chats` chats and
/// twice as many contacts, half of them in a chat.
fn comparisons(chats: usize) -> usize {
    let contacts: Vec<usize> = (0..2 * chats).rev().collect();
    let compared = Cell::new(0);
    let counted = |key| Counted {
        key,
        compared: &compared,
    };
    let left = left_out(&[], &contacts, (0..chats).map(counted), |key| counted(*key));
    assert!(left.eq(contacts.iter().take(chats)), "in their own order");
    compared.get()
}

#[test]
fn twice_the_chats_take_about_twice_the_comparisons() {
    for chats in [50, 200, 1_000] {
        let (once, twice) = (comparisons(chats), comparisons(2 * chats));
        // The control: it counts. One look at every chat for each contact would
        // take four times as many.
        assert!(once >= chats, "{chats}: {once}");
        assert!(twice < 3 * once, "{chats}: {once}, then {twice}");
    }
}

#[test]
fn a_contact_with_an_unsent_message_stands_first_and_none_stands_twice() {
    let left: Vec<u8> = left_out(&[4, 2], &[1, 2, 3, 4, 5], [3, 4].into_iter(), |key| *key)
        .copied()
        .collect();
    assert_eq!(left, [2, 1, 5]);
}

#[test]
fn a_row_has_the_number_that_was_read_with_it_and_no_other_row_is_looked_at() {
    // Two rows of one account, as no store gives them: a look for the number by
    // the account would give both the first one.
    let rows = [3, 5].map(|unread| ChatRowLine {
        unread,
        ..heard(1, "x")
    });
    let mut shell = opened(Ok(page(rows.to_vec())));
    let numbers = |shell: &Shell| -> Vec<u64> {
        let rows = shell.column().rows;
        rows.iter().map(|row| row.unread).collect()
    };
    // Bruno and Chen have no chat, and no number.
    assert_eq!(numbers(&shell), [3, 5, 0, 0]);
    shell.chats.fault = Some(ListFault::Unclassified);
    assert_eq!(numbers(&shell), [0; 4]);
}

#[test]
fn a_mark_in_progress_takes_the_number_of_its_own_row_only() {
    let rows = vec![
        ChatRowLine {
            unread: 3,
            ..heard(1, "x")
        },
        ChatRowLine {
            unread: 5,
            ..heard(2, "y")
        },
    ];
    let mut shell = opened(Ok(page(rows)));
    shell.marks.due(key(1), row(0));
    let numbers: Vec<_> = shell
        .column()
        .rows
        .iter()
        .map(|row| (row.contact.account, row.unread))
        .collect();
    assert_eq!(numbers, [(key(1), 0), (key(2), 5), (key(3), 0)]);
}
