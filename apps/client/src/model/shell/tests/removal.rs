// SPDX-License-Identifier: AGPL-3.0-only
//! Deleting a contact: the confirmation, the call, and what shows after it.
//! Nothing is deleted before the confirmation.

use std::collections::BTreeSet;

use super::conversation::{chatting, listed};
use super::{moved, op, refused, reload, user};
use crate::model::shell::{
    Composer, ComposerPhase, Erase, Full, Main, Op, Outcome, PortAnswer, Refusal, Removal, Shell,
    ShellEffect, ShellEvent, Subject, UserEvent,
};
use crate::port::chat::{ChatEvent, ContactPage, DeleteFault, LinkState, ListFault};
use crate::port::doubles::chat::{contact, key, slice};

/// The details of Ada (1) open, over a list of Ada and Bruno (2).
fn on_ada() -> Shell {
    let mut shell = listed();
    moved(&mut shell, user(UserEvent::ContactPressed(key(1))));
    shell
}

/// The confirmation for Ada, asked from her details.
fn asking() -> Shell {
    let mut shell = on_ada();
    moved(&mut shell, user(UserEvent::DeletePressed));
    shell
}

/// The operation of the deletion that runs in `effect`.
#[track_caller]
fn op_of(effect: &ShellEffect) -> Op {
    let ShellEffect::DeleteContact { op, .. } = effect else {
        panic!("no deletion: {effect:?}");
    };
    *op
}

/// The shell with the deletion of Ada running, and its operation.
fn deleting() -> (Shell, Op) {
    let mut shell = asking();
    let effect = moved(&mut shell, user(UserEvent::DeleteConfirmed));
    let op = op_of(&effect);
    (shell, op)
}

/// The answer of the deletion of the contact `byte`.
fn deleted(op: Op, byte: u8, answer: Result<(), DeleteFault>) -> ShellEvent {
    ShellEvent::Port(PortAnswer::ContactDeleted {
        op,
        with: key(byte),
        answer,
    })
}

#[test]
fn delete_in_the_details_asks_first_for_that_contact_and_deletes_nothing() {
    let mut shell = on_ada();
    let effect = moved(&mut shell, user(UserEvent::DeletePressed));
    assert_eq!(effect, ShellEffect::None);
    assert_eq!(
        shell.removal,
        Some(Removal::Asking {
            with: Subject::of(&contact(1, "Ada")),
            fault: None
        })
    );
    assert_eq!(shell.contacts.rows.len(), 2);
}

#[test]
fn delete_with_no_details_open_is_refused() {
    let mut home = listed();
    assert_eq!(
        refused(&mut home, user(UserEvent::DeletePressed)),
        Refusal::Unexpected
    );
    let mut chat = chatting(listed(), 1, slice(vec![]));
    assert_eq!(
        refused(&mut chat, user(UserEvent::DeletePressed)),
        Refusal::Unexpected
    );
}

#[test]
fn delete_for_a_contact_the_list_does_not_hold_is_refused() {
    let mut shell = on_ada();
    shell.contacts.rows.retain(|row| row.account != key(1));
    assert_eq!(
        refused(&mut shell, user(UserEvent::DeletePressed)),
        Refusal::Unexpected
    );
}

#[test]
fn delete_while_another_dialog_or_page_lies_over_the_shell_is_refused() {
    let mut adding = on_ada();
    moved(&mut adding, user(UserEvent::AddPressed));
    let mut erasing = on_ada();
    moved(&mut erasing, user(UserEvent::EraseThisPressed));
    assert!(matches!(erasing.erase, Some(Erase::Asking { .. })));
    let mut settings = on_ada();
    moved(&mut settings, user(UserEvent::SettingsPressed));
    for mut shell in [adding, erasing, settings] {
        assert_eq!(
            refused(&mut shell, user(UserEvent::DeletePressed)),
            Refusal::Unexpected
        );
    }
}

#[test]
fn the_other_dialogs_and_the_settings_are_refused_while_the_confirmation_is_open() {
    for event in [
        UserEvent::AddPressed,
        UserEvent::EraseThisPressed,
        UserEvent::SettingsPressed,
    ] {
        let mut shell = asking();
        assert_eq!(refused(&mut shell, user(event)), Refusal::Unexpected);
    }
}

#[test]
fn cancel_closes_the_confirmation_and_deletes_nothing() {
    let mut shell = asking();
    let effect = moved(&mut shell, user(UserEvent::DeleteCancelled));
    assert_eq!(effect, ShellEffect::None);
    assert_eq!(shell.removal, None);
    assert_eq!(shell.contacts.rows.len(), 2);
}

#[test]
fn cancel_with_nothing_open_is_refused() {
    let mut shell = on_ada();
    assert_eq!(
        refused(&mut shell, user(UserEvent::DeleteCancelled)),
        Refusal::Unexpected
    );
}

#[test]
fn only_the_confirmation_deletes_and_it_names_its_contact() {
    let mut shell = asking();
    let effect = moved(&mut shell, user(UserEvent::DeleteConfirmed));
    assert_eq!(
        effect,
        ShellEffect::DeleteContact {
            op: op(1),
            with: key(1)
        }
    );
    assert_eq!(
        shell.removal,
        Some(Removal::Deleting {
            with: Subject::of(&contact(1, "Ada")),
            op: op(1)
        })
    );
}

#[test]
fn nothing_but_the_press_confirms_and_the_confirmation_waits_for_it() {
    let events = [
        ShellEvent::Runtime(ChatEvent::Received { from: key(2) }),
        ShellEvent::Runtime(ChatEvent::Link(LinkState::Unreachable)),
        ShellEvent::Runtime(ChatEvent::Link(LinkState::Connected)),
    ];
    for event in events {
        let mut shell = asking();
        let before = shell.removal.clone();
        let outcome = shell.apply(event.clone());
        assert!(
            !matches!(outcome, Outcome::Moved(ShellEffect::DeleteContact { .. })),
            "{event:?}"
        );
        assert_eq!(shell.removal, before, "{event:?}");
    }
}

#[test]
fn confirm_with_no_confirmation_open_is_refused() {
    let mut shell = on_ada();
    assert_eq!(
        refused(&mut shell, user(UserEvent::DeleteConfirmed)),
        Refusal::Unexpected
    );
}

#[test]
fn a_deletion_that_runs_is_neither_repeated_nor_cancelled() {
    let (mut shell, _) = deleting();
    assert_eq!(
        refused(&mut shell, user(UserEvent::DeleteConfirmed)),
        Refusal::Busy
    );
    assert_eq!(
        refused(&mut shell, user(UserEvent::DeleteCancelled)),
        Refusal::Busy
    );
}

#[test]
fn a_deletion_that_worked_removes_the_row_shows_the_home_and_reads_the_list_again() {
    let (mut shell, op) = deleting();
    let effect = moved(&mut shell, deleted(op, 1, Ok(())));
    assert_eq!(shell.removal, None);
    assert_eq!(shell.contacts.rows, vec![contact(2, "Bruno")]);
    assert_eq!(shell.main, Main::Home);
    assert_eq!(effect, reload(&shell));
}

#[test]
fn a_deletion_drops_everything_the_shell_kept_of_that_contact_and_nothing_of_the_others() {
    let (mut shell, op) = deleting();
    for byte in [1, 2] {
        shell.composers.insert(
            key(byte),
            Composer {
                phase: ComposerPhase::Full(Full::Chat),
                form: 1,
                refill: None,
                unsent: None,
            },
        );
        shell.pending.insert(key(byte), Vec::new());
        shell.local.insert(key(byte), Vec::new());
        shell.sent_again.insert(key(byte), BTreeSet::new());
    }
    shell.deleted = Some(key(1));
    moved(&mut shell, deleted(op, 1, Ok(())));
    assert!(!shell.composers.contains_key(&key(1)));
    assert!(!shell.pending.contains_key(&key(1)));
    assert!(!shell.local.contains_key(&key(1)));
    assert!(!shell.sent_again.contains_key(&key(1)));
    assert_eq!(shell.deleted, None);
    for kept in [
        shell.composers.contains_key(&key(2)),
        shell.pending.contains_key(&key(2)),
        shell.local.contains_key(&key(2)),
        shell.sent_again.contains_key(&key(2)),
    ] {
        assert!(kept);
    }
}

#[test]
fn a_deletion_keeps_the_marker_of_the_history_deleted_of_another_contact() {
    let (mut shell, op) = deleting();
    shell.deleted = Some(key(2));
    moved(&mut shell, deleted(op, 1, Ok(())));
    assert_eq!(shell.deleted, Some(key(2)));
}

#[test]
fn a_deletion_leaves_the_details_of_another_contact_open() {
    let (mut shell, op) = deleting();
    // The person opened Bruno's details behind the dialog: the page still shows him.
    shell.main = Main::Contact(crate::model::shell::Details::of(key(2)));
    moved(&mut shell, deleted(op, 1, Ok(())));
    assert!(matches!(&shell.main, Main::Contact(details) if details.account == key(2)));
}

#[test]
fn a_deletion_while_the_list_is_read_queues_one_more_read() {
    let (mut shell, op) = deleting();
    shell.contacts.loading = true;
    let effect = moved(&mut shell, deleted(op, 1, Ok(())));
    // The contacts wait for the read that runs; the chats do not.
    assert_eq!(effect, ShellEffect::LoadChats { keep: 0 });
    assert!(shell.contacts.again);
}

#[test]
fn a_deletion_that_failed_stays_on_the_confirmation_with_its_reason() {
    for fault in [
        DeleteFault::NotAContact,
        DeleteFault::Store,
        DeleteFault::Closed,
        DeleteFault::Unclassified,
    ] {
        let (mut shell, op) = deleting();
        let effect = moved(&mut shell, deleted(op, 1, Err(fault)));
        assert_eq!(effect, ShellEffect::None, "{fault:?}");
        assert_eq!(
            shell.removal,
            Some(Removal::Asking {
                with: Subject::of(&contact(1, "Ada")),
                fault: Some(fault)
            }),
            "{fault:?}"
        );
        assert_eq!(shell.contacts.rows.len(), 2, "{fault:?}");
    }
}

#[test]
fn the_same_button_tries_a_failed_deletion_again_with_a_new_operation() {
    let (mut shell, op) = deleting();
    moved(&mut shell, deleted(op, 1, Err(DeleteFault::Store)));
    let effect = moved(&mut shell, user(UserEvent::DeleteConfirmed));
    assert_ne!(op_of(&effect), op);
    assert_eq!(
        shell.removal,
        Some(Removal::Deleting {
            with: Subject::of(&contact(1, "Ada")),
            op: op_of(&effect)
        })
    );
}

#[test]
fn the_answer_of_another_operation_or_contact_is_refused() {
    let (mut shell, _) = deleting();
    assert_eq!(
        refused(&mut shell, deleted(op(99), 1, Ok(()))),
        Refusal::Unexpected
    );
    let (mut shell, op) = deleting();
    assert_eq!(
        refused(&mut shell, deleted(op, 2, Ok(()))),
        Refusal::Unexpected
    );
}

#[test]
fn an_answer_with_no_deletion_waiting_is_refused() {
    let mut shell = asking();
    assert_eq!(
        refused(&mut shell, deleted(op(0), 1, Ok(()))),
        Refusal::Unexpected
    );
    let mut shell = on_ada();
    assert_eq!(
        refused(&mut shell, deleted(op(0), 1, Ok(()))),
        Refusal::Unexpected
    );
}

#[test]
fn a_list_read_that_no_longer_holds_the_contact_closes_the_question() {
    let mut shell = asking();
    shell.contacts.loading = true;
    let page = ContactPage {
        rows: vec![contact(2, "Bruno")],
        unreadable: 0,
        more: None,
    };
    moved(
        &mut shell,
        ShellEvent::Port(PortAnswer::ContactsLoaded(Ok(page))),
    );
    assert_eq!(shell.removal, None);
    assert_eq!(shell.main, Main::Home);
}

#[test]
fn a_list_read_that_still_holds_the_contact_or_failed_keeps_the_question() {
    let page = ContactPage {
        rows: vec![contact(1, "Ada"), contact(2, "Bruno")],
        unreadable: 0,
        more: None,
    };
    for answer in [Ok(page), Err(ListFault::Unclassified)] {
        let mut shell = asking();
        shell.contacts.loading = true;
        moved(
            &mut shell,
            ShellEvent::Port(PortAnswer::ContactsLoaded(answer)),
        );
        assert!(matches!(shell.removal, Some(Removal::Asking { .. })));
    }
}

#[test]
fn a_list_read_that_drops_the_contact_while_it_is_deleted_keeps_the_deletion_waiting() {
    let (mut shell, op) = deleting();
    shell.contacts.loading = true;
    let page = ContactPage {
        rows: vec![contact(2, "Bruno")],
        unreadable: 0,
        more: None,
    };
    moved(
        &mut shell,
        ShellEvent::Port(PortAnswer::ContactsLoaded(Ok(page))),
    );
    assert_eq!(
        shell.removal,
        Some(Removal::Deleting {
            with: Subject::of(&contact(1, "Ada")),
            op
        })
    );
    moved(&mut shell, deleted(op, 1, Ok(())));
    assert_eq!(shell.removal, None);
}
