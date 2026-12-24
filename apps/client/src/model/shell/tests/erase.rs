// SPDX-License-Identifier: AGPL-3.0-only
//! Deleting the history of one chat: the list, the confirmation, the call,
//! and what shows after it. Nothing is deleted before the confirmation.

use super::conversation::{chatting, conversation, holding, listed};
use super::{moved, op, refused, user};
use crate::model::shell::{
    Composer, ComposerPhase, Erase, Full, Main, Op, PortAnswer, Refusal, Shell, ShellEffect,
    ShellEvent, Subject, UserEvent,
};
use crate::port::chat::Direction;
use crate::port::doubles::chat::{contact, key, line, slice};
use crate::port::space::ClearFault;

/// The chat with Ada, one message in it.
fn with_ada() -> Shell {
    chatting(
        listed(),
        1,
        slice(vec![line(0, Direction::Received, "hola Sam", 0)]),
    )
}

/// The confirmation for Ada, asked from her chat.
fn asking() -> Shell {
    let mut shell = with_ada();
    moved(&mut shell, user(UserEvent::EraseThisPressed));
    shell
}

/// The operation of the deletion that runs in `effect`.
#[track_caller]
fn op_of(effect: &ShellEffect) -> Op {
    let ShellEffect::DeleteHistory { op, .. } = effect else {
        panic!("no deletion: {effect:?}");
    };
    *op
}

/// The shell with the deletion for Ada running, and its operation.
fn deleting() -> (Shell, Op) {
    let mut shell = asking();
    let effect = moved(&mut shell, user(UserEvent::EraseConfirmed));
    let op = op_of(&effect);
    (shell, op)
}

/// The answer of the deletion of the history of `byte`.
fn deleted(op: Op, byte: u8, answer: Result<(), ClearFault>) -> ShellEvent {
    ShellEvent::Port(PortAnswer::HistoryDeleted {
        op,
        with: key(byte),
        answer,
    })
}

#[test]
fn delete_in_the_chat_asks_first_and_deletes_nothing() {
    let mut shell = with_ada();
    let effect = moved(&mut shell, user(UserEvent::EraseThisPressed));
    assert_eq!(effect, ShellEffect::None);
    assert_eq!(
        shell.erase,
        Some(Erase::Asking {
            with: Subject::of(&contact(1, "Ada")),
            fault: None
        })
    );
}

#[test]
fn delete_in_the_details_asks_first_for_that_contact() {
    let mut shell = listed();
    moved(&mut shell, user(UserEvent::ContactPressed(key(2))));
    let effect = moved(&mut shell, user(UserEvent::EraseThisPressed));
    assert_eq!(effect, ShellEffect::None);
    assert_eq!(
        shell.erase,
        Some(Erase::Asking {
            with: Subject::of(&contact(2, "Bruno")),
            fault: None
        })
    );
}

#[test]
fn delete_with_no_chat_open_is_refused() {
    let mut shell = listed();
    assert_eq!(
        refused(&mut shell, user(UserEvent::EraseThisPressed)),
        Refusal::Unexpected
    );
}

#[test]
fn delete_while_the_add_flow_is_open_is_refused() {
    let mut shell = with_ada();
    moved(&mut shell, user(UserEvent::AddPressed));
    assert_eq!(
        refused(&mut shell, user(UserEvent::EraseThisPressed)),
        Refusal::Unexpected
    );
}

#[test]
fn the_list_of_chats_opens_from_the_notice_and_asks_for_no_chat_yet() {
    let mut shell = with_ada();
    let effect = moved(&mut shell, user(UserEvent::ErasePickPressed));
    assert_eq!(effect, ShellEffect::None);
    assert_eq!(shell.erase, Some(Erase::Choosing));
}

#[test]
fn the_list_of_chats_is_refused_when_there_is_no_chat() {
    let mut shell = Shell::new();
    shell.link = crate::model::shell::Link::Open(crate::port::chat::LinkState::Connected);
    assert_eq!(
        refused(&mut shell, user(UserEvent::ErasePickPressed)),
        Refusal::Unexpected
    );
}

#[test]
fn a_chat_of_the_list_asks_for_the_confirmation_of_that_chat() {
    let mut shell = with_ada();
    moved(&mut shell, user(UserEvent::ErasePickPressed));
    let effect = moved(&mut shell, user(UserEvent::EraseChatPicked(key(2))));
    assert_eq!(effect, ShellEffect::None);
    assert_eq!(
        shell.erase,
        Some(Erase::Asking {
            with: Subject::of(&contact(2, "Bruno")),
            fault: None
        })
    );
}

#[test]
fn a_chat_the_list_does_not_hold_is_refused() {
    let mut shell = with_ada();
    moved(&mut shell, user(UserEvent::ErasePickPressed));
    assert_eq!(
        refused(&mut shell, user(UserEvent::EraseChatPicked(key(9)))),
        Refusal::Unexpected
    );
}

#[test]
fn a_pick_with_no_list_open_is_refused() {
    let mut shell = with_ada();
    assert_eq!(
        refused(&mut shell, user(UserEvent::EraseChatPicked(key(2)))),
        Refusal::Unexpected
    );
}

#[test]
fn cancel_closes_the_list_and_the_confirmation_and_deletes_nothing() {
    for open in [UserEvent::ErasePickPressed, UserEvent::EraseThisPressed] {
        let mut shell = with_ada();
        moved(&mut shell, user(open));
        let effect = moved(&mut shell, user(UserEvent::EraseCancelled));
        assert_eq!(effect, ShellEffect::None);
        assert_eq!(shell.erase, None);
    }
}

#[test]
fn cancel_with_nothing_open_is_refused() {
    let mut shell = with_ada();
    assert_eq!(
        refused(&mut shell, user(UserEvent::EraseCancelled)),
        Refusal::Unexpected
    );
}

#[test]
fn only_the_confirmation_deletes_and_it_names_its_chat() {
    let mut shell = asking();
    let effect = moved(&mut shell, user(UserEvent::EraseConfirmed));
    assert!(
        matches!(effect, ShellEffect::DeleteHistory { with, .. } if with == key(1)),
        "{effect:?}"
    );
    assert!(matches!(shell.erase, Some(Erase::Deleting { .. })));
}

#[test]
fn confirm_with_no_confirmation_open_is_refused() {
    let mut shell = with_ada();
    assert_eq!(
        refused(&mut shell, user(UserEvent::EraseConfirmed)),
        Refusal::Unexpected
    );
    moved(&mut shell, user(UserEvent::ErasePickPressed));
    assert_eq!(
        refused(&mut shell, user(UserEvent::EraseConfirmed)),
        Refusal::Unexpected
    );
}

#[test]
fn a_deletion_that_runs_is_neither_repeated_nor_cancelled() {
    let (mut shell, _) = deleting();
    assert_eq!(
        refused(&mut shell, user(UserEvent::EraseConfirmed)),
        Refusal::Busy
    );
    assert_eq!(
        refused(&mut shell, user(UserEvent::EraseCancelled)),
        Refusal::Busy
    );
}

#[test]
fn a_deletion_that_worked_closes_the_dialog_and_reads_the_chat_again() {
    let (mut shell, op) = deleting();
    let effect = moved(&mut shell, deleted(op, 1, Ok(())));
    assert_eq!(
        effect,
        ShellEffect::LoadPage {
            with: key(1),
            older: None
        }
    );
    assert_eq!(shell.erase, None);
    assert_eq!(shell.deleted, Some(key(1)));
    assert!(conversation(&shell).lines.is_empty());
}

#[test]
fn a_deletion_from_the_list_opens_the_chat_that_was_emptied() {
    let mut shell = with_ada();
    moved(&mut shell, user(UserEvent::ErasePickPressed));
    moved(&mut shell, user(UserEvent::EraseChatPicked(key(2))));
    let effect = moved(&mut shell, user(UserEvent::EraseConfirmed));
    let op = op_of(&effect);
    let effect = moved(&mut shell, deleted(op, 2, Ok(())));
    assert_eq!(
        effect,
        ShellEffect::LoadPage {
            with: key(2),
            older: None
        }
    );
    assert_eq!(conversation(&shell).with, key(2));
}

#[test]
fn a_deletion_from_the_details_stays_on_the_details() {
    let mut shell = listed();
    moved(&mut shell, user(UserEvent::ContactPressed(key(2))));
    moved(&mut shell, user(UserEvent::EraseThisPressed));
    let effect = moved(&mut shell, user(UserEvent::EraseConfirmed));
    let op = op_of(&effect);
    let effect = moved(&mut shell, deleted(op, 2, Ok(())));
    assert_eq!(effect, ShellEffect::LoadChats { keep: 0 });
    assert!(says_erased(&shell));
    assert_eq!(shell.erase, None);
}

/// Whether the details, which are open, say that the history was deleted.
fn says_erased(shell: &Shell) -> bool {
    let Main::Contact(details) = &shell.main else {
        panic!("not on the details: {:?}", shell.main);
    };
    details.erased
}

#[test]
fn the_details_say_that_the_history_is_gone_until_the_next_press() {
    let mut shell = listed();
    moved(&mut shell, user(UserEvent::ContactPressed(key(2))));
    moved(&mut shell, user(UserEvent::EraseThisPressed));
    assert!(!says_erased(&shell));
    let effect = moved(&mut shell, user(UserEvent::EraseConfirmed));
    moved(&mut shell, deleted(op_of(&effect), 2, Ok(())));
    assert!(says_erased(&shell));

    // A press on the same page, and another contact and back.
    let mut compared = shell.clone();
    moved(&mut compared, user(UserEvent::ComparePressed));
    assert!(!says_erased(&compared));
    let mut left = shell.clone();
    moved(&mut left, user(UserEvent::ContactPressed(key(1))));
    assert!(!says_erased(&left));
    moved(&mut left, user(UserEvent::ContactPressed(key(2))));
    assert!(!says_erased(&left));

    // Asked again: a deletion that then fails leaves no line of the one before.
    moved(&mut shell, user(UserEvent::EraseThisPressed));
    assert!(!says_erased(&shell));
    let effect = moved(&mut shell, user(UserEvent::EraseConfirmed));
    moved(
        &mut shell,
        deleted(op_of(&effect), 2, Err(ClearFault::Store)),
    );
    assert!(!says_erased(&shell));
}

#[test]
fn a_deletion_that_worked_makes_room_so_every_notice_of_a_full_history_goes() {
    let (mut shell, op) = deleting();
    shell.composers.insert(
        key(1),
        Composer {
            phase: ComposerPhase::Full(Full::Chat),
            form: 3,
            refill: Some(crate::port::chat::MessageText::new("kept".to_owned())),
            unsent: None,
        },
    );
    shell.composers.insert(
        key(2),
        Composer {
            phase: ComposerPhase::Full(Full::Device),
            form: 1,
            refill: None,
            unsent: None,
        },
    );
    moved(&mut shell, deleted(op, 1, Ok(())));
    assert_eq!(shell.composer(key(1)).phase, ComposerPhase::Ready);
    assert_eq!(shell.composer(key(2)).phase, ComposerPhase::Ready);
    // The text that was refused stays in its box.
    assert_eq!(
        shell
            .composer(key(1))
            .refill
            .as_ref()
            .map(crate::port::chat::MessageText::as_text),
        Some("kept")
    );
}

#[test]
fn a_deletion_forgets_the_marks_and_the_lines_of_that_chat_and_keeps_what_was_typed() {
    let (shell, op) = deleting();
    let mut shell = holding(holding(shell, 1), 2);
    let before = shell.clone();
    moved(&mut shell, deleted(op, 1, Ok(())));
    assert!(!shell.sent_again.contains_key(&key(1)));
    assert!(!shell.local.contains_key(&key(1)));
    // The text in the box is not history. Its copy in the profile went with the
    // chat, and so did the message that was not sent.
    let kept = Composer {
        unsent: None,
        ..before.composer(key(1))
    };
    assert_eq!(shell.composer(key(1)), kept);
    assert_eq!(shell.composer(key(2)), before.composer(key(2)));
    assert_eq!(shell.pending.get(&key(1)), None);
    assert_eq!(shell.pending.get(&key(2)), before.pending.get(&key(2)));
    // Nothing of the chat with Bruno goes.
    assert_eq!(
        shell.sent_again.get(&key(2)),
        before.sent_again.get(&key(2))
    );
    assert_eq!(shell.local.get(&key(2)), before.local.get(&key(2)));
}

#[test]
fn a_deletion_that_failed_stays_on_the_confirmation_with_its_reason() {
    for fault in [
        ClearFault::Store,
        ClearFault::Damaged,
        ClearFault::Closed,
        ClearFault::NotAContact,
        ClearFault::Unclassified,
    ] {
        let (mut shell, op) = deleting();
        let effect = moved(&mut shell, deleted(op, 1, Err(fault)));
        assert_eq!(effect, ShellEffect::None);
        assert_eq!(
            shell.erase,
            Some(Erase::Asking {
                with: Subject::of(&contact(1, "Ada")),
                fault: Some(fault)
            })
        );
        assert_eq!(shell.deleted, None);
    }
}

#[test]
fn the_same_button_tries_a_failed_deletion_again() {
    let (mut shell, op) = deleting();
    moved(&mut shell, deleted(op, 1, Err(ClearFault::Store)));
    let effect = moved(&mut shell, user(UserEvent::EraseConfirmed));
    assert_ne!(op_of(&effect), op);
}

#[test]
fn the_answer_of_another_operation_is_refused() {
    let (mut shell, op) = deleting();
    assert_eq!(
        refused(&mut shell, deleted(self::op(u64::MAX), 1, Ok(()))),
        Refusal::Unexpected
    );
    assert_eq!(
        refused(&mut shell, deleted(op, 2, Ok(()))),
        Refusal::Unexpected
    );
}

#[test]
fn an_answer_with_no_deletion_waiting_is_refused() {
    let mut shell = with_ada();
    assert_eq!(
        refused(&mut shell, deleted(op(0), 1, Ok(()))),
        Refusal::Unexpected
    );
}

#[test]
fn the_text_of_a_refused_send_is_still_in_the_box_after_a_deletion() {
    let mut shell = with_ada();
    shell.composers.insert(
        key(1),
        Composer {
            phase: ComposerPhase::Full(Full::Chat),
            form: 2,
            refill: Some(crate::port::chat::MessageText::new("hola".to_owned())),
            unsent: None,
        },
    );
    moved(&mut shell, user(UserEvent::EraseThisPressed));
    let effect = moved(&mut shell, user(UserEvent::EraseConfirmed));
    moved(&mut shell, deleted(op_of(&effect), 1, Ok(())));
    assert_eq!(shell.composer(key(1)).form, 2);
    assert!(shell.composer(key(1)).refill.is_some());
}
