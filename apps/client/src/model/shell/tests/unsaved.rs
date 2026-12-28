// SPDX-License-Identifier: AGPL-3.0-only
//! A received message that found no room in the history: which chat says it,
//! what its row says, and until when.

use super::conversation::{chatting, listed};
use super::keep::{newest, page, save};
use super::{moved, user};
use crate::model::shell::{
    Choice, Composer, ComposerPhase, Full, PortAnswer, Shell, ShellEffect, ShellEvent, UserEvent,
};
use crate::port::chat::{
    AccountKey, ChatEvent, Direction, MessageText, NotSavedWhy, StoreFault, Trust,
};
use crate::port::doubles::chat::{chat_row, contact, key, slice};
use crate::port::space::KeepNewest;

/// The two causes that are about room, with the history each one names.
const NO_ROOM: [(NotSavedWhy, Full); 2] = [
    (NotSavedWhy::ChatFull, Full::Chat),
    (NotSavedWhy::HistoryFull, Full::Device),
];

/// The open chat with Ada, with Bruno in the list too.
fn with_ada() -> Shell {
    chatting(listed(), 1, slice(vec![]))
}

/// A message of `from` was not stored, because of `why`.
fn unsaved(shell: &mut Shell, from: AccountKey, why: NotSavedWhy) {
    let effect = moved(
        shell,
        ShellEvent::Runtime(ChatEvent::ReceivedNotSaved {
            from,
            why,
            text: MessageText::new("hola".to_owned()),
        }),
    );
    assert_eq!(effect, ShellEffect::None);
}

/// The notice the open chat shows.
#[track_caller]
fn notice(shell: &Shell) -> Option<Full> {
    let chat = shell.chat().expect("a chat is open");
    shell.unsaved_notice(chat)
}

/// Whether the row of each contact of the list says it, in the order of the
/// list.
fn rows(shell: &Shell) -> Vec<(AccountKey, bool)> {
    let rows = shell.column().rows;
    rows.iter()
        .map(|row| (row.contact.account, row.unsaved))
        .collect()
}

/// The history of `with` is deleted, asked from the list of chats.
fn delete(shell: &mut Shell, with: AccountKey) {
    moved(shell, user(UserEvent::ErasePickPressed));
    moved(shell, user(UserEvent::EraseChatPicked(with)));
    let effect = moved(shell, user(UserEvent::EraseConfirmed));
    let ShellEffect::DeleteHistory { op, .. } = effect else {
        panic!("no deletion: {effect:?}");
    };
    moved(
        shell,
        ShellEvent::Port(PortAnswer::HistoryDeleted {
            op,
            with,
            answer: Ok(()),
        }),
    );
}

#[test]
fn a_full_history_is_told_in_the_open_chat_of_the_sender_and_its_row_stays_as_it_was() {
    for (why, full) in NO_ROOM {
        let mut shell = with_ada();
        assert_eq!(notice(&shell), None);
        unsaved(&mut shell, key(1), why);
        assert_eq!(notice(&shell), Some(full), "{why:?}");
        assert_eq!(rows(&shell), [(key(1), false), (key(2), false)], "{why:?}");
        assert_eq!(shell.local_of(key(1)).len(), 1, "the line stays");
    }
}

#[test]
fn any_other_cause_keeps_the_line_alone_and_lifts_no_notice() {
    let mut shell = with_ada();
    unsaved(&mut shell, key(1), NotSavedWhy::Other);
    unsaved(&mut shell, key(2), NotSavedWhy::Other);
    assert_eq!(notice(&shell), None);
    assert_eq!(rows(&shell), [(key(1), false), (key(2), false)]);
    assert_eq!(shell.local_of(key(1)).len(), 1);
    unsaved(&mut shell, key(1), NotSavedWhy::ChatFull);
    unsaved(&mut shell, key(1), NotSavedWhy::Other);
    assert_eq!(notice(&shell), Some(Full::Chat));
}

#[test]
fn the_newest_cause_is_the_one_of_the_notice() {
    let mut shell = with_ada();
    unsaved(&mut shell, key(1), NotSavedWhy::ChatFull);
    unsaved(&mut shell, key(1), NotSavedWhy::HistoryFull);
    assert_eq!(notice(&shell), Some(Full::Device));
}

#[test]
fn a_chat_that_is_not_open_says_it_on_its_row_until_it_is_opened() {
    for (why, full) in NO_ROOM {
        let mut shell = with_ada();
        unsaved(&mut shell, key(2), why);
        // Nothing over the chat of another contact.
        assert_eq!(notice(&shell), None, "{why:?}");
        assert_eq!(rows(&shell), [(key(1), false), (key(2), true)], "{why:?}");
        moved(&mut shell, user(UserEvent::ChatPressed(key(2))));
        assert_eq!(notice(&shell), Some(full), "{why:?}");
        assert_eq!(rows(&shell), [(key(1), false), (key(2), false)], "{why:?}");
        // The notice is still there after another chat; the row says it again
        // only for another message.
        moved(&mut shell, user(UserEvent::ChatPressed(key(1))));
        assert_eq!(notice(&shell), None, "{why:?}");
        assert_eq!(rows(&shell), [(key(1), false), (key(2), false)], "{why:?}");
        unsaved(&mut shell, key(2), why);
        assert_eq!(rows(&shell), [(key(1), false), (key(2), true)], "{why:?}");
    }
}

#[test]
fn with_no_chat_open_the_row_says_it_with_a_stored_message_and_without() {
    let mut shell = listed();
    shell.chats.rows = vec![chat_row(contact(2, "Bruno"), Direction::Received, "Hi", 1)];
    unsaved(&mut shell, key(2), NotSavedWhy::ChatFull);
    unsaved(&mut shell, key(1), NotSavedWhy::HistoryFull);
    // Each keeps its place: Ada, with no stored message, is after the chats.
    assert_eq!(rows(&shell), [(key(2), true), (key(1), true)]);
}

#[test]
fn a_refused_send_takes_the_place_of_the_notice_while_it_is_shown() {
    let mut shell = with_ada();
    unsaved(&mut shell, key(1), NotSavedWhy::ChatFull);
    for (phase, shown) in [
        (ComposerPhase::Full(Full::Device), None),
        (ComposerPhase::NotStored(StoreFault::NotWritten), None),
        (ComposerPhase::Ready, Some(Full::Chat)),
    ] {
        let composer = Composer {
            phase,
            form: 1,
            refill: None,
            unsent: None,
        };
        shell.composers.insert(key(1), composer);
        assert_eq!(notice(&shell), shown, "{phase:?}");
    }
}

#[test]
fn a_chat_that_takes_no_message_shows_it_whatever_was_refused_before() {
    let mut shell = with_ada();
    unsaved(&mut shell, key(1), NotSavedWhy::ChatFull);
    let refused = Composer {
        phase: ComposerPhase::Full(Full::Device),
        form: 1,
        refill: None,
        unsent: None,
    };
    shell.composers.insert(key(1), refused);
    assert_eq!(notice(&shell), None);
    for row in &mut shell.contacts.rows {
        row.trust = Trust::KeysChangedVerified;
    }
    assert_eq!(notice(&shell), Some(Full::Chat));
}

#[test]
fn a_deleted_history_lifts_its_own_notice_and_the_ones_of_the_whole_history() {
    let mut shell = with_ada();
    unsaved(&mut shell, key(2), NotSavedWhy::ChatFull);
    unsaved(&mut shell, key(1), NotSavedWhy::HistoryFull);
    delete(&mut shell, key(2));
    // Its row says nothing either: the message of the session went with it.
    assert_eq!(rows(&shell), [(key(1), false), (key(2), false)]);
    moved(&mut shell, user(UserEvent::ChatPressed(key(2))));
    assert_eq!(notice(&shell), None);
    moved(&mut shell, user(UserEvent::ChatPressed(key(1))));
    assert_eq!(notice(&shell), None, "there is room for the next one");
}

#[test]
fn a_deleted_history_makes_no_room_in_another_chat_that_is_full() {
    let mut shell = with_ada();
    unsaved(&mut shell, key(1), NotSavedWhy::ChatFull);
    delete(&mut shell, key(2));
    moved(&mut shell, user(UserEvent::ChatPressed(key(1))));
    assert_eq!(notice(&shell), Some(Full::Chat));
}

#[test]
fn a_row_says_it_after_room_was_made_too_until_the_chat_is_opened() {
    let mut shell = with_ada();
    unsaved(&mut shell, key(2), NotSavedWhy::HistoryFull);
    delete(&mut shell, key(1));
    assert_eq!(rows(&shell), [(key(1), false), (key(2), true)]);
    moved(&mut shell, user(UserEvent::ChatPressed(key(2))));
    assert_eq!(notice(&shell), None);
    assert_eq!(rows(&shell), [(key(1), false), (key(2), false)]);
}

/// What the chat with Ada says after the retention went from `was` to `new`.
#[track_caller]
fn after_a_save(was: Option<KeepNewest>, new: Option<KeepNewest>) -> Option<Full> {
    let mut shell = page(was);
    unsaved(&mut shell, key(1), NotSavedWhy::ChatFull);
    let submit = new.map_or_else(
        || save(Choice::All, ""),
        |new| save(Choice::Newest, &new.rows().to_string()),
    );
    let mut effect = moved(&mut shell, submit);
    if effect == ShellEffect::None {
        effect = moved(&mut shell, user(UserEvent::KeepConfirmed));
    }
    let ShellEffect::SetKeep { op, keep } = effect else {
        panic!("nothing is saved: {effect:?}");
    };
    assert_eq!(keep, new);
    let answer = Ok(());
    moved(
        &mut shell,
        ShellEvent::Port(PortAnswer::KeepSet { op, keep, answer }),
    );
    assert!(rows(&shell).contains(&(key(1), true)));
    moved(&mut shell, user(UserEvent::ChatPressed(key(1))));
    notice(&shell)
}

#[test]
fn only_a_retention_that_deletes_messages_lifts_the_notice() {
    assert_eq!(after_a_save(None, Some(newest(300))), None);
    assert_eq!(after_a_save(Some(newest(500)), Some(newest(300))), None);
    let kept = Some(Full::Chat);
    assert_eq!(after_a_save(Some(newest(300)), Some(newest(500))), kept);
    assert_eq!(after_a_save(Some(newest(300)), None), kept);
}
