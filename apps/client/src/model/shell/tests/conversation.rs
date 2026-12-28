// SPDX-License-Identifier: AGPL-3.0-only
//! The conversation: how it opens, how its pages fill it, what the runtime
//! changes in it, and how it closes.

use std::collections::BTreeSet;

use super::composer::{answered, submit};
use super::{enter, moved, page_asked, page_comes, refused, reload, unsent};
use crate::model::shell::{
    AddFlow, AddPhase, Check, Composer, ComposerPhase, ContactDevices, ContactProfile,
    Conversation, Details, LocalLine, Main, Pending, PortAnswer, Refusal, SendTicket, Shell,
    ShellEffect, ShellEvent, TextOf, UserEvent, Way,
};
use crate::port::chat::{
    AddedBy, ChatContact, ChatEvent, ContactFacts, ContactLine, ContactPage, ContactsCursor,
    Direction, HasWritten, HistoryFault, HistorySlice, Line, LinkState, MessageText, NotSavedWhy,
    SendFault, SendOutcome,
};
use crate::port::doubles::chat::{
    added, at, by_username, chat_row, contact, key, known_as, line, me, row, slice,
};

/// An open shell whose side column holds Ada (1) and Bruno (2).
pub(super) fn listed() -> Shell {
    let mut shell = Shell::new();
    shell.link = crate::model::shell::Link::Open(LinkState::Connected);
    shell.me = Some(me("Sam Rivera", "sam"));
    shell.contacts.rows = vec![contact(1, "Ada"), contact(2, "Bruno")];
    shell
}

/// `shell` with the conversation of `byte` open and its newest page read
/// with `lines`. The devices of the contact did not change, and nothing asks for
/// them again.
pub(super) fn chatting(mut shell: Shell, byte: u8, lines: HistorySlice) -> Shell {
    moved(
        &mut shell,
        ShellEvent::User(UserEvent::ChatPressed(key(byte))),
    );
    page_comes(&mut shell, None, Ok(lines));
    if let Main::Conversation(chat) = &mut shell.main {
        *chat.contact_devices = ContactDevices::new();
    }
    shell
}

/// The open conversation of `shell`.
#[track_caller]
pub(super) fn conversation(shell: &Shell) -> &Conversation {
    match &shell.main {
        Main::Conversation(conversation) => conversation,
        Main::Home | Main::Contact(_) | Main::Requests(_) => {
            panic!("no conversation is open: {:?}", shell.main)
        }
    }
}

/// `shell` with one of everything it can keep for the chat with `byte`: the
/// mark of a message sent again, a line of this session, a failed row, and a
/// composer with a text in its box.
pub(super) fn holding(mut shell: Shell, byte: u8) -> Shell {
    let text = |text: &str| MessageText::new(text.to_owned());
    shell.sent_again.insert(key(byte), BTreeSet::from([row(0)]));
    shell.local.insert(
        key(byte),
        vec![LocalLine {
            number: 0,
            text: text("not stored"),
        }],
    );
    shell.pending.insert(
        key(byte),
        vec![Pending {
            ticket: SendTicket::new(u64::from(byte)),
            of: TextOf::Unsent(unsent(SendTicket::new(u64::from(byte)))),
            text: text("not sent"),
            after: Some(at(0)),
            known: true,
            failed: Some(SendFault::NotSent),
            doubt: false,
        }],
    );
    shell.composers.insert(
        key(byte),
        Composer {
            phase: ComposerPhase::Ready,
            form: 4,
            refill: Some(text("typed")),
            unsent: Some(row(60)),
        },
    );
    shell
}

/// The page `lines` of the open chat came, asked with `older`.
#[track_caller]
fn page(shell: &mut Shell, older: Option<u64>, lines: HistorySlice) {
    page_comes(shell, older.map(at), Ok(lines));
}

#[test]
fn a_chat_row_opens_its_conversation_and_reads_the_newest_page() {
    let mut shell = listed();
    let effect = moved(&mut shell, ShellEvent::User(UserEvent::ChatPressed(key(1))));
    let ShellEffect::LoadPage(read) = effect else {
        panic!("no read of a page: {effect:?}");
    };
    assert_eq!((read.with, read.opening, read.older), (key(1), 1, None));
    let first = Conversation {
        opening: 1,
        newest_read: Some(read.op),
        contact_devices: Box::new(ContactDevices::of_an_opening()),
        ..Conversation::new(key(1))
    };
    assert_eq!(conversation(&shell), &first);
}

#[test]
fn a_row_the_list_does_not_hold_opens_nothing() {
    let mut shell = listed();
    let refusal = refused(&mut shell, ShellEvent::User(UserEvent::ChatPressed(key(9))));
    assert_eq!(refusal, Refusal::Unexpected);
}

#[test]
fn the_row_of_the_open_chat_reads_nothing_again() {
    let mut shell = chatting(listed(), 1, slice(vec![]));
    let before = shell.clone();
    let effect = moved(&mut shell, ShellEvent::User(UserEvent::ChatPressed(key(1))));
    assert_eq!(effect, ShellEffect::None);
    assert_eq!(shell, before);
}

/// The open chat with Ada, with one message, a text in its box and a fault of its
/// newest page.
fn not_read_again() -> Shell {
    let newest = slice(vec![line(50, Direction::Received, "x", 1)]);
    let mut shell = chatting(holding(listed(), 1), 1, newest);
    page_comes(&mut shell, None, Err(HistoryFault::Store));
    shell
}

#[test]
fn the_row_of_an_open_chat_with_a_fault_asks_for_its_newest_page_and_changes_nothing_else() {
    let mut shell = not_read_again();
    let before = shell.clone();
    let effect = moved(&mut shell, ShellEvent::User(UserEvent::ChatPressed(key(1))));
    assert_eq!(page_asked(&effect), (key(1), None));
    let asked = Conversation {
        newest_read: None,
        ..conversation(&shell).clone()
    };
    assert_eq!(&asked, conversation(&before));
    assert_eq!(shell.composers, before.composers);
    page(
        &mut shell,
        None,
        slice(vec![line(51, Direction::Received, "y", 2)]),
    );
    let chat = conversation(&shell);
    assert_eq!((chat.fault(), chat.lines.len()), (None, 2));
}

#[test]
fn the_row_of_an_open_chat_with_a_fault_asks_nothing_while_its_newest_page_is_read() {
    let mut shell = not_read_again();
    let press = || ShellEvent::User(UserEvent::ChatPressed(key(1)));
    moved(&mut shell, press());
    let before = shell.clone();
    assert_eq!(moved(&mut shell, press()), ShellEffect::None);
    assert_eq!(shell, before);
}

#[test]
fn chat_details_opens_the_details_of_the_contact_of_the_chat() {
    let mut shell = chatting(listed(), 2, slice(vec![]));
    let effect = moved(&mut shell, ShellEvent::User(UserEvent::DetailsPressed));
    let ShellEffect::LoadContactProfile { op, account } = effect else {
        panic!("no read of the profile in {effect:?}");
    };
    assert_eq!(account, key(2));
    assert_eq!(
        shell.main,
        Main::Contact(Details {
            profile: ContactProfile::Loading(op),
            ..Details::of(key(2))
        })
    );
}

#[test]
fn chat_details_without_a_chat_is_refused() {
    let mut shell = listed();
    assert_eq!(
        refused(&mut shell, ShellEvent::User(UserEvent::DetailsPressed)),
        Refusal::Unexpected
    );
}

#[test]
fn send_a_message_on_the_card_just_added_closes_the_flow_and_opens_the_chat() {
    let mut shell = listed();
    let ana = added(5, "Ana");
    shell.add = Some(AddFlow {
        way: Way::Card,
        phase: AddPhase::Added {
            added: ana.clone(),
            check: Check::Idle,
        },
        compared: false,
    });
    let effect = moved(&mut shell, ShellEvent::User(UserEvent::SendMessagePressed));
    assert_eq!(page_asked(&effect), (key(5), None));
    assert_eq!(shell.add, None);
    assert_eq!(conversation(&shell).with, key(5));
    // The list read after the add may not be back yet: the contact the port
    // added is a row until it is.
    assert_eq!(shell.row(key(5)), Some(&ana.contact));
}

#[test]
fn send_a_message_in_the_details_opens_the_chat_of_that_contact() {
    let mut shell = listed();
    moved(
        &mut shell,
        ShellEvent::User(UserEvent::ContactPressed(key(2))),
    );
    let effect = moved(&mut shell, ShellEvent::User(UserEvent::SendMessagePressed));
    assert_eq!(page_asked(&effect), (key(2), None));
    assert_eq!(conversation(&shell).with, key(2));
}

#[test]
fn send_a_message_with_no_contact_in_view_is_refused() {
    let mut shell = listed();
    assert_eq!(
        refused(&mut shell, ShellEvent::User(UserEvent::SendMessagePressed)),
        Refusal::Unexpected
    );
}

#[test]
fn a_page_fills_the_lines_by_place_oldest_first() {
    let shell = chatting(
        listed(),
        1,
        slice(vec![
            line(4, Direction::Received, "hola", 10),
            line(5, Direction::Sent, "qué tal", 20),
        ]),
    );
    let chat = conversation(&shell);
    assert!(!chat.reads_newest());
    let places: Vec<u64> = chat.lines.keys().map(|place| place.value()).collect();
    assert_eq!(places, [4, 5]);
    assert_eq!(chat.older(), Some(at(4)));
}

#[test]
fn a_re_read_page_shows_each_position_once() {
    let mut shell = chatting(
        listed(),
        1,
        slice(vec![line(0, Direction::Received, "hola", 10)]),
    );
    page(
        &mut shell,
        None,
        slice(vec![
            line(0, Direction::Received, "hola", 10),
            line(1, Direction::Received, "otra vez", 11),
        ]),
    );
    let chat = conversation(&shell);
    assert_eq!(chat.lines.len(), 2);
    assert_eq!(chat.older(), None);
}

#[test]
fn a_reset_slice_replaces_the_lines() {
    let mut shell = chatting(
        listed(),
        1,
        slice(vec![
            line(7, Direction::Sent, "uno", 10),
            line(8, Direction::Sent, "dos", 11),
        ]),
    );
    let reset = HistorySlice {
        lines: vec![line(0, Direction::Received, "nuevo", 30)],
        reset: true,
        contact: None,
        unsent: None,
    };
    page(&mut shell, None, reset);
    let places: Vec<u64> = conversation(&shell)
        .lines
        .keys()
        .map(|place| place.value())
        .collect();
    assert_eq!(places, [0]);
}

#[test]
fn older_reads_the_page_before_the_oldest_message() {
    let mut shell = chatting(
        listed(),
        1,
        slice(vec![line(50, Direction::Received, "x", 1)]),
    );
    let effect = moved(&mut shell, ShellEvent::User(UserEvent::OlderPressed));
    assert_eq!(page_asked(&effect), (key(1), Some(at(50))));
    assert!(conversation(&shell).reads_older());
    // A second press waits for the first.
    assert_eq!(
        refused(&mut shell, ShellEvent::User(UserEvent::OlderPressed)),
        Refusal::Busy
    );
    page(
        &mut shell,
        Some(50),
        slice(vec![line(49, Direction::Sent, "antes", 0)]),
    );
    let chat = conversation(&shell);
    assert!(!chat.reads_older());
    assert_eq!(chat.older(), Some(at(49)));
}

#[test]
fn an_older_page_of_the_opening_before_says_nothing_about_this_one() {
    let newest = slice(vec![line(50, Direction::Received, "x", 1)]);
    let mut shell = chatting(listed(), 1, newest);
    let effect = moved(&mut shell, ShellEvent::User(UserEvent::OlderPressed));
    let ShellEffect::LoadPage(read) = effect else {
        panic!("no read of a page: {effect:?}");
    };
    for with in [key(2), key(1)] {
        moved(&mut shell, ShellEvent::User(UserEvent::ChatPressed(with)));
    }
    for answer in [
        Ok(slice(vec![line(49, Direction::Received, "antes", 0)])),
        Ok(slice(Vec::new())),
        Err(HistoryFault::Store),
    ] {
        let late = ShellEvent::Port(PortAnswer::PageLoaded { read, answer });
        assert_eq!(refused(&mut shell, late), Refusal::Unexpected);
        let chat = conversation(&shell);
        assert!(chat.is_reading());
        assert!(chat.lines.is_empty());
        assert_eq!(chat.fault(), None);
    }
}

#[test]
fn a_message_sent_before_the_first_page_came_ends_the_reading_with_its_line() {
    let mut shell = listed();
    moved(&mut shell, ShellEvent::User(UserEvent::ChatPressed(key(1))));
    enter(&mut shell, submit("hola"));
    assert!(conversation(&shell).is_reading());
    let stored = SendOutcome {
        row: row(0),
        warned: false,
        slice: slice(vec![line(0, Direction::Sent, "hola", 1)]),
    };
    answered(&mut shell, 1, Ok(stored));
    let chat = conversation(&shell);
    assert!(!chat.is_reading());
    assert_eq!(chat.lines.len(), 1);
}

#[test]
fn older_with_no_older_message_is_refused() {
    let mut shell = chatting(
        listed(),
        1,
        slice(vec![line(0, Direction::Received, "x", 1)]),
    );
    assert_eq!(
        refused(&mut shell, ShellEvent::User(UserEvent::OlderPressed)),
        Refusal::Unexpected
    );
}

#[test]
fn the_answer_of_the_newest_page_leaves_an_older_read_running() {
    let mut shell = chatting(
        listed(),
        1,
        slice(vec![line(50, Direction::Received, "x", 1)]),
    );
    moved(&mut shell, ShellEvent::User(UserEvent::OlderPressed));
    moved(
        &mut shell,
        ShellEvent::Runtime(ChatEvent::Received { from: key(1) }),
    );
    page(
        &mut shell,
        None,
        slice(vec![line(51, Direction::Received, "y", 2)]),
    );
    let chat = conversation(&shell);
    assert!(chat.reads_older());
    assert!(!chat.reads_newest());
}

#[test]
fn a_page_that_was_not_read_keeps_its_fault_and_its_lines() {
    let mut shell = chatting(
        listed(),
        1,
        slice(vec![line(0, Direction::Received, "x", 1)]),
    );
    page_comes(&mut shell, None, Err(HistoryFault::Damaged));
    let chat = conversation(&shell);
    assert_eq!(chat.fault(), Some(HistoryFault::Damaged));
    assert_eq!(chat.lines.len(), 1);
    assert!(!chat.reads_newest());
}

#[test]
fn an_answer_for_another_conversation_is_refused() {
    let mut home = listed();
    let mut shell = home.clone();
    moved(&mut shell, ShellEvent::User(UserEvent::ChatPressed(key(1))));
    let answer = shell.page_answer(None, Ok(slice(vec![])));
    moved(&mut shell, ShellEvent::User(UserEvent::ChatPressed(key(2))));
    for shell in [&mut shell, &mut home] {
        assert_eq!(refused(shell, answer.clone()), Refusal::Unexpected);
    }
}

#[test]
fn a_message_of_the_open_chat_reads_the_newest_page() {
    let mut shell = chatting(listed(), 1, slice(vec![]));
    let effect = moved(
        &mut shell,
        ShellEvent::Runtime(ChatEvent::Received { from: key(1) }),
    );
    assert_eq!(page_asked(&effect), (key(1), None));
    assert!(conversation(&shell).reads_newest());
}

#[test]
fn a_message_of_another_contact_reads_no_page_of_the_open_chat() {
    let mut shell = chatting(listed(), 1, slice(vec![]));
    let mut expected = shell.clone();
    expected.chats.loading = true;
    let effect = moved(
        &mut shell,
        ShellEvent::Runtime(ChatEvent::Received { from: key(2) }),
    );
    // Only the chats of the column are read.
    assert_eq!(effect, ShellEffect::LoadChats { keep: 0 });
    assert_eq!(shell, expected);
}

#[test]
fn a_message_of_a_sender_the_list_does_not_hold_reads_the_list() {
    let mut shell = chatting(listed(), 1, slice(vec![]));
    let effect = moved(
        &mut shell,
        ShellEvent::Runtime(ChatEvent::Received { from: key(7) }),
    );
    assert_eq!(effect, reload(&shell));
}

#[test]
fn a_received_message_does_not_rebuild_the_composer() {
    let mut shell = chatting(listed(), 1, slice(vec![]));
    let form = shell.composer(key(1));
    moved(
        &mut shell,
        ShellEvent::Runtime(ChatEvent::Received { from: key(1) }),
    );
    page(
        &mut shell,
        None,
        slice(vec![line(0, Direction::Received, "x", 1)]),
    );
    moved(
        &mut shell,
        ShellEvent::Runtime(ChatEvent::ReceivedNotSaved {
            from: key(1),
            why: NotSavedWhy::Other,
            text: MessageText::new("y".to_owned()),
        }),
    );
    assert_eq!(shell.composer(key(1)), form);
}

#[test]
fn a_message_this_device_could_not_store_shows_for_this_session() {
    let mut shell = chatting(listed(), 1, slice(vec![]));
    let effect = moved(
        &mut shell,
        ShellEvent::Runtime(ChatEvent::ReceivedNotSaved {
            from: key(1),
            why: NotSavedWhy::Other,
            text: MessageText::new("sin guardar".to_owned()),
        }),
    );
    assert_eq!(effect, ShellEffect::None);
    let local = shell.local_of(key(1));
    assert_eq!(local.len(), 1);
    assert_eq!(local[0].text.as_text(), "sin guardar");
    // One of another contact is not shown here: the open conversation and
    // its lines stay as they were.
    let before = shell.clone();
    let effect = moved(
        &mut shell,
        ShellEvent::Runtime(ChatEvent::ReceivedNotSaved {
            from: key(2),
            why: NotSavedWhy::Other,
            text: MessageText::new("otra".to_owned()),
        }),
    );
    assert_eq!(effect, ShellEffect::None);
    assert_eq!(shell.main, before.main);
    assert_eq!(shell.local_of(key(1)), before.local_of(key(1)));
}

#[test]
fn a_message_not_stored_for_a_chat_that_is_not_open_shows_when_it_opens() {
    // The node was told to delete it: the session is the only place it is.
    let mut shell = chatting(listed(), 1, slice(vec![]));
    moved(
        &mut shell,
        ShellEvent::Runtime(ChatEvent::ReceivedNotSaved {
            from: key(2),
            why: NotSavedWhy::Other,
            text: MessageText::new("otra".to_owned()),
        }),
    );
    moved(&mut shell, ShellEvent::User(UserEvent::HomePressed));
    moved(&mut shell, ShellEvent::User(UserEvent::ChatPressed(key(2))));
    let local = shell.local_of(key(2));
    assert_eq!(local.len(), 1);
    assert_eq!(local[0].text.as_text(), "otra");
    // Leaving and opening the chat again keeps it.
    moved(&mut shell, ShellEvent::User(UserEvent::ChatPressed(key(1))));
    moved(&mut shell, ShellEvent::User(UserEvent::ChatPressed(key(2))));
    assert_eq!(shell.local_of(key(2)).len(), 1);
}

#[test]
fn the_messages_not_stored_of_one_contact_are_bounded_newest_last() {
    let mut shell = listed();
    for n in 0..crate::model::shell::LOCAL_KEPT + 2 {
        moved(
            &mut shell,
            ShellEvent::Runtime(ChatEvent::ReceivedNotSaved {
                from: key(1),
                why: NotSavedWhy::Other,
                text: MessageText::new(format!("m{n}")),
            }),
        );
    }
    let local = shell.local_of(key(1));
    assert_eq!(local.len(), crate::model::shell::LOCAL_KEPT);
    assert_eq!(local[0].text.as_text(), "m2");
}

#[test]
fn a_list_without_the_contact_closes_its_chat() {
    let mut shell = chatting(listed(), 2, slice(vec![]));
    moved(
        &mut shell,
        ShellEvent::Port(PortAnswer::ContactsLoaded(Ok(ContactPage {
            rows: vec![contact(1, "Ada")],
            unreadable: 0,
            more: None,
        }))),
    );
    assert_eq!(shell.main, Main::Home);
}

#[test]
fn home_leaves_the_chat() {
    let mut shell = chatting(listed(), 2, slice(vec![]));
    moved(&mut shell, ShellEvent::User(UserEvent::HomePressed));
    assert_eq!(shell.main, Main::Home);
}

/// An open shell whose conversation with Ada (1), added as `added_by` and
/// `has_written`, has read `lines`.
pub(super) fn known_chat(added_by: AddedBy, has_written: HasWritten, lines: Vec<Line>) -> Shell {
    let mut shell = listed();
    shell.contacts.rows[0] = known_as(1, "Ada", added_by, has_written);
    chatting(shell, 1, slice(lines))
}

/// The contact page of the rows `rows`, read from the first one.
fn contacts_read(rows: Vec<ContactLine>) -> ShellEvent {
    ShellEvent::Port(PortAnswer::ContactsLoaded(Ok(ContactPage {
        rows,
        unreadable: 0,
        more: None,
    })))
}

#[test]
fn a_contact_added_by_card_or_by_username_has_the_note_until_a_message_of_it_shows() {
    for added_by in [AddedBy::Card, AddedBy::Username] {
        let mut shell = known_chat(added_by, HasWritten::NoneStored, Vec::new());
        assert!(shell.awaits_answer(), "{added_by:?}");
        // An own message is none of the contact, on this page or an older one.
        page(
            &mut shell,
            None,
            slice(vec![line(50, Direction::Sent, "hola", 10)]),
        );
        assert!(shell.awaits_answer(), "{added_by:?}");
        page(
            &mut shell,
            None,
            slice(vec![line(51, Direction::Received, "hi", 11)]),
        );
        assert!(!shell.awaits_answer(), "{added_by:?}");
    }
}

#[test]
fn a_contact_the_library_says_has_written_has_no_note_in_an_empty_chat() {
    for added_by in [AddedBy::Card, AddedBy::Username, AddedBy::Request] {
        let shell = known_chat(added_by, HasWritten::Yes, Vec::new());
        assert!(!shell.awaits_answer(), "{added_by:?}");
    }
}

#[test]
fn a_contact_the_library_cannot_say_about_has_no_note() {
    for added_by in [AddedBy::Request, AddedBy::NotKnown] {
        let shell = known_chat(added_by, HasWritten::NotKnown, Vec::new());
        assert!(!shell.awaits_answer(), "{added_by:?}");
    }
}

#[test]
fn a_message_that_could_not_be_saved_ends_the_note_while_it_is_on_the_screen() {
    let mut shell = known_chat(AddedBy::Card, HasWritten::NoneStored, Vec::new());
    assert!(shell.awaits_answer());
    moved(
        &mut shell,
        ShellEvent::Runtime(ChatEvent::ReceivedNotSaved {
            from: key(1),
            why: NotSavedWhy::Other,
            text: MessageText::new("hi".to_owned()),
        }),
    );
    assert!(!shell.awaits_answer());
    // The library counts what it stored: its answer did not change.
    assert_eq!(shell.facts(key(1)).has_written, HasWritten::NoneStored);
}

/// `shell` after the history of Ada (1) was deleted from her chat, which reads
/// its empty first page.
fn with_history_deleted(mut shell: Shell) -> Shell {
    moved(&mut shell, ShellEvent::User(UserEvent::EraseThisPressed));
    let effect = moved(&mut shell, ShellEvent::User(UserEvent::EraseConfirmed));
    let ShellEffect::DeleteHistory { op, with } = effect else {
        panic!("no deletion: {effect:?}");
    };
    let answer = Ok(());
    moved(
        &mut shell,
        ShellEvent::Port(PortAnswer::HistoryDeleted { op, with, answer }),
    );
    page(&mut shell, None, slice(Vec::new()));
    assert!(conversation(&shell).lines.is_empty());
    shell
}

#[test]
fn a_deleted_history_does_not_bring_back_the_note() {
    let hi = line(0, Direction::Received, "hi", 10);
    // The list was read after the message, or before it and never again.
    for read_again in [true, false] {
        let mut shell = known_chat(AddedBy::Card, HasWritten::NoneStored, Vec::new());
        moved(
            &mut shell,
            ShellEvent::Runtime(ChatEvent::Received { from: key(1) }),
        );
        page(&mut shell, None, slice(vec![hi.clone()]));
        if read_again {
            shell.contacts.rows[0] = known_as(1, "Ada", AddedBy::Card, HasWritten::Yes);
        }
        let shell = with_history_deleted(shell);
        assert!(!shell.awaits_answer(), "{read_again}");
    }
    // The control: the deletion of own messages alone leaves the note.
    let own = vec![line(0, Direction::Sent, "hola", 10)];
    let shell = known_chat(AddedBy::Card, HasWritten::NoneStored, own);
    assert!(with_history_deleted(shell).awaits_answer());
}

#[test]
fn a_list_read_that_a_message_overtook_is_read_again_before_it_says_anything() {
    let before = known_as(1, "Ada", AddedBy::Card, HasWritten::NoneStored);
    let mut shell = known_chat(AddedBy::Card, HasWritten::NoneStored, Vec::new());
    moved(&mut shell, ShellEvent::Runtime(ChatEvent::ContactsChanged));
    assert!(shell.contacts.loading);
    moved(
        &mut shell,
        ShellEvent::Runtime(ChatEvent::Received { from: key(1) }),
    );
    let effect = moved(&mut shell, contacts_read(vec![before]));
    assert!(
        matches!(effect, ShellEffect::LoadContacts { .. }),
        "{effect:?}"
    );
    assert_eq!(shell.facts(key(1)).has_written, HasWritten::NotKnown);
}

#[test]
fn the_row_of_a_chat_never_says_how_the_contact_was_added() {
    let ada = known_as(1, "Ada", AddedBy::Card, HasWritten::NoneStored);
    let mut shell = known_chat(AddedBy::Card, HasWritten::NoneStored, Vec::new());
    let of_a_chat = ContactLine {
        facts: ContactFacts::NOT_KNOWN,
        ..ada.clone()
    };
    // The chats are read after the contacts: the facts stay those of the list.
    shell.chats.rows = vec![chat_row(of_a_chat.clone(), Direction::Sent, "hola", 10)];
    assert_eq!(shell.facts(key(1)), ada.facts);
    assert!(shell.awaits_answer());
    // A contact on a page of the list not read makes no claim.
    shell.contacts.rows.clear();
    assert_eq!(shell.row(key(1)), Some(&of_a_chat));
    assert_eq!(shell.facts(key(1)), ContactFacts::NOT_KNOWN);
    assert!(!shell.awaits_answer());
}

#[test]
fn an_open_chat_keeps_its_note_when_its_contact_is_past_the_page_read_again() {
    let ada = known_as(1, "Ada", AddedBy::Card, HasWritten::NoneStored);
    let mut shell = known_chat(AddedBy::Card, HasWritten::NoneStored, Vec::new());
    shell.chats.rows = vec![chat_row(ada.clone(), Direction::Sent, "hola", 10)];
    moved(&mut shell, ShellEvent::Runtime(ChatEvent::ContactsChanged));
    moved(
        &mut shell,
        ShellEvent::Port(PortAnswer::ContactsLoaded(Ok(ContactPage {
            rows: vec![contact(2, "Bruno")],
            unreadable: 0,
            more: Some(ContactsCursor::new(1)),
        }))),
    );
    assert_eq!(shell.facts(key(1)), ada.facts);
    assert!(shell.awaits_answer());
}

/// An open shell whose list of chats holds Cleo (9), a contact of a page of the
/// contact list not read.
fn past_the_page() -> Shell {
    let mut shell = listed();
    shell.contacts.more = Some(ContactsCursor::new(1));
    let cleo = ContactLine {
        facts: ContactFacts::NOT_KNOWN,
        ..contact(9, "Cleo")
    };
    shell.chats.rows = vec![chat_row(cleo, Direction::Sent, "hola", 10)];
    shell
}

/// The newest page of a chat with no message, read with its contact.
fn with_contact(contact: ChatContact) -> HistorySlice {
    HistorySlice {
        contact: Some(contact),
        ..slice(Vec::new())
    }
}

#[test]
fn a_contact_past_the_page_of_the_list_has_the_note_of_one_that_is_on_it() {
    for added_by in [AddedBy::Card, AddedBy::Username] {
        let facts = known_as(9, "Cleo", added_by, HasWritten::NoneStored).facts;
        let held = with_contact(ChatContact::Held(facts));
        let shell = chatting(past_the_page(), 9, held);
        assert_eq!(shell.facts(key(9)), facts);
        assert!(shell.awaits_answer(), "{added_by:?}");
        // The control: with no read of the contact there is no note.
        let not_read = chatting(past_the_page(), 9, slice(Vec::new()));
        assert_eq!(not_read.facts(key(9)), ContactFacts::NOT_KNOWN);
        assert!(!not_read.awaits_answer(), "{added_by:?}");
    }
}

#[test]
fn no_contact_and_one_that_cannot_be_read_have_no_note_and_are_told_apart() {
    for answer in [ChatContact::NoContact, ChatContact::NotKnown] {
        let shell = chatting(past_the_page(), 9, with_contact(answer));
        assert_eq!(conversation(&shell).contact.answer(), Some(answer));
        assert_eq!(shell.facts(key(9)), ContactFacts::NOT_KNOWN);
        assert!(!shell.awaits_answer(), "{answer:?}");
        // What the list said before it is out of date too.
        let mut listed = listed();
        listed.contacts.rows[0] = by_username(1, "Ada");
        let shell = chatting(listed, 1, with_contact(answer));
        assert!(!shell.awaits_answer(), "{answer:?}");
    }
}

#[test]
fn a_contact_read_before_a_message_of_it_came_never_says_that_none_did() {
    let facts = known_as(9, "Cleo", AddedBy::Card, HasWritten::NoneStored).facts;
    let old = || with_contact(ChatContact::Held(facts));
    let mut shell = chatting(past_the_page(), 9, old());
    let received = ShellEvent::Runtime(ChatEvent::Received { from: key(9) });
    moved(&mut shell, received);
    assert_eq!(shell.facts(key(9)).has_written, HasWritten::NotKnown);
    // The page asked before the message brings the old answer.
    page(&mut shell, None, old());
    assert_eq!(shell.facts(key(9)).has_written, HasWritten::NotKnown);
    assert_eq!(shell.facts(key(9)).added_by, AddedBy::Card);
    assert!(!shell.awaits_answer());
}

#[test]
fn an_older_page_says_nothing_of_the_contact_and_changes_nothing() {
    let facts = known_as(9, "Cleo", AddedBy::Card, HasWritten::NoneStored).facts;
    let newest = HistorySlice {
        contact: Some(ChatContact::Held(facts)),
        ..slice(vec![line(50, Direction::Sent, "hola", 10)])
    };
    let mut shell = chatting(past_the_page(), 9, newest);
    moved(&mut shell, ShellEvent::User(UserEvent::OlderPressed));
    let older = slice(vec![line(49, Direction::Sent, "uno", 9)]);
    page(&mut shell, Some(50), older);
    assert_eq!(shell.facts(key(9)), facts);
    assert!(shell.awaits_answer());
}

#[test]
fn the_note_waits_for_the_first_page_and_for_an_open_chat() {
    let mut shell = listed();
    shell.contacts.rows[0] = by_username(1, "Ada");
    moved(&mut shell, ShellEvent::User(UserEvent::ChatPressed(key(1))));
    assert!(!shell.awaits_answer(), "the first page is still read");
    page(&mut shell, None, slice(Vec::new()));
    assert!(shell.awaits_answer());
    moved(&mut shell, ShellEvent::User(UserEvent::HomePressed));
    assert!(!shell.awaits_answer());
}

#[test]
fn a_message_read_at_another_place_is_held_once() {
    // A row key names one element of the page: two lines with the same key
    // would break the list.
    let received = |place, key: u64| crate::port::chat::Line {
        row: row(key),
        ..line(place, Direction::Received, "x", 0)
    };
    let mut shell = chatting(listed(), 1, slice(vec![received(4, 4), received(5, 5)]));
    page(&mut shell, None, slice(vec![received(6, 4)]));
    let rows: Vec<(u64, _)> = conversation(&shell)
        .lines
        .iter()
        .map(|(at, line)| (at.value(), line.row))
        .collect();
    assert_eq!(rows, [(5, row(5)), (6, row(4))]);
}
