// SPDX-License-Identifier: AGPL-3.0-only
//! The alias of a contact: the dialog, the call, and what shows after it.
//! Nothing is saved before "Save", and a text with nothing in it makes no
//! call.

use super::conversation::{chatting, listed};
use super::{moved, op, refused, reload, user};
use crate::model::shell::{
    Alias, Main, Op, PortAnswer, Refusal, Removal, Shell, ShellEffect, ShellEvent, Subject,
    Unalias, UserEvent,
};
use crate::port::chat::{
    AliasFault, ChatEvent, ContactName, ContactPage, LinkState, LocalNameText,
};
use crate::port::doubles::chat::{contact, key, slice};

/// The text `typed`, as the form sends it.
fn typed(text: &str) -> LocalNameText {
    LocalNameText::new(text.to_owned())
}

/// The save of `text`.
fn save(text: &str) -> ShellEvent {
    user(UserEvent::AliasSubmitted(typed(text)))
}

/// The details of Ada (1) open, over a list of Ada and Bruno (2).
fn on_ada() -> Shell {
    let mut shell = listed();
    moved(&mut shell, user(UserEvent::ContactPressed(key(1))));
    shell
}

/// The dialog for Ada, asked from her details.
fn asking() -> Shell {
    let mut shell = on_ada();
    moved(&mut shell, user(UserEvent::AliasPressed));
    shell
}

/// The shell with the save of "Mum" for Ada running, and its operation.
fn saving() -> (Shell, Op) {
    let mut shell = asking();
    let effect = moved(&mut shell, save("Mum"));
    let ShellEffect::SetAlias { op, .. } = effect else {
        panic!("no alias: {effect:?}");
    };
    (shell, op)
}

/// The answer of the save of the contact `byte`.
fn aliased(op: Op, byte: u8, answer: Result<(), AliasFault>) -> ShellEvent {
    ShellEvent::Port(PortAnswer::AliasSet {
        op,
        with: key(byte),
        answer,
    })
}

#[test]
fn alias_in_the_details_asks_first_for_that_contact_and_saves_nothing() {
    let mut shell = on_ada();
    let effect = moved(&mut shell, user(UserEvent::AliasPressed));
    assert_eq!(effect, ShellEffect::None);
    assert_eq!(
        shell.alias,
        Some(Alias::Asking {
            with: Subject::of(&contact(1, "Ada")),
            fault: None
        })
    );
    assert_eq!(
        shell.contacts.rows,
        vec![contact(1, "Ada"), contact(2, "Bruno")]
    );
}

#[test]
fn alias_with_no_details_open_is_refused() {
    let mut home = listed();
    assert_eq!(
        refused(&mut home, user(UserEvent::AliasPressed)),
        Refusal::Unexpected
    );
    let mut chat = chatting(listed(), 1, slice(vec![]));
    assert_eq!(
        refused(&mut chat, user(UserEvent::AliasPressed)),
        Refusal::Unexpected
    );
}

#[test]
fn alias_for_a_contact_the_list_does_not_hold_is_refused() {
    let mut shell = on_ada();
    shell.contacts.rows.retain(|row| row.account != key(1));
    assert_eq!(
        refused(&mut shell, user(UserEvent::AliasPressed)),
        Refusal::Unexpected
    );
}

#[test]
fn alias_under_another_dialog_or_page_is_refused_and_the_other_way_round() {
    let mut adding = on_ada();
    moved(&mut adding, user(UserEvent::AddPressed));
    let mut deleting = on_ada();
    moved(&mut deleting, user(UserEvent::DeletePressed));
    assert!(matches!(deleting.removal, Some(Removal::Asking { .. })));
    let mut settings = on_ada();
    moved(&mut settings, user(UserEvent::SettingsPressed));
    for mut shell in [adding, deleting, settings] {
        assert_eq!(
            refused(&mut shell, user(UserEvent::AliasPressed)),
            Refusal::Unexpected
        );
    }
    for event in [
        UserEvent::AddPressed,
        UserEvent::DeletePressed,
        UserEvent::EraseThisPressed,
        UserEvent::SettingsPressed,
    ] {
        let mut shell = asking();
        assert_eq!(refused(&mut shell, user(event)), Refusal::Unexpected);
    }
}

#[test]
fn cancel_closes_the_dialog_and_saves_nothing() {
    let mut shell = asking();
    let effect = moved(&mut shell, user(UserEvent::AliasCancelled));
    assert_eq!(effect, ShellEffect::None);
    assert_eq!(shell.alias, None);
    assert_eq!(
        shell.contacts.rows,
        vec![contact(1, "Ada"), contact(2, "Bruno")]
    );
}

#[test]
fn cancel_and_save_with_no_dialog_open_are_refused() {
    let mut shell = on_ada();
    assert_eq!(
        refused(&mut shell, user(UserEvent::AliasCancelled)),
        Refusal::Unexpected
    );
    assert_eq!(refused(&mut shell, save("Mum")), Refusal::Unexpected);
}

#[test]
fn only_the_save_aliases_and_it_names_its_contact_and_the_alias_without_its_spaces() {
    let mut shell = asking();
    let effect = moved(&mut shell, save("  Mum \t"));
    assert_eq!(
        effect,
        ShellEffect::SetAlias {
            op: op(1),
            with: key(1),
            name: typed("Mum"),
        }
    );
    assert_eq!(
        shell.alias,
        Some(Alias::Saving {
            with: Subject::of(&contact(1, "Ada")),
            op: op(1)
        })
    );
}

#[test]
fn a_text_with_nothing_in_it_makes_no_call_and_says_so() {
    for blank in ["", "   ", "\t \n"] {
        let mut shell = asking();
        let effect = moved(&mut shell, save(blank));
        assert_eq!(effect, ShellEffect::None, "{blank:?}");
        assert_eq!(
            shell.alias,
            Some(Alias::Asking {
                with: Subject::of(&contact(1, "Ada")),
                fault: Some(AliasFault::Empty)
            }),
            "{blank:?}"
        );
        assert_eq!(shell.next_op, 1, "{blank:?}");
    }
}

#[test]
fn nothing_but_the_press_saves_and_the_dialog_waits_for_it() {
    let events = [
        ShellEvent::Runtime(ChatEvent::Received { from: key(2) }),
        ShellEvent::Runtime(ChatEvent::Link(LinkState::Unreachable)),
        ShellEvent::Runtime(ChatEvent::Link(LinkState::Connected)),
    ];
    for event in events {
        let mut shell = asking();
        let before = shell.alias.clone();
        let outcome = shell.apply(event.clone());
        assert!(
            !matches!(
                outcome,
                crate::model::shell::Outcome::Moved(ShellEffect::SetAlias { .. })
            ),
            "{event:?}"
        );
        assert_eq!(shell.alias, before, "{event:?}");
    }
}

#[test]
fn a_save_that_runs_is_neither_repeated_nor_cancelled() {
    let (mut shell, _) = saving();
    assert_eq!(refused(&mut shell, save("Mum")), Refusal::Busy);
    assert_eq!(
        refused(&mut shell, user(UserEvent::AliasCancelled)),
        Refusal::Busy
    );
}

#[test]
fn a_save_that_worked_closes_the_dialog_and_reads_the_list_again() {
    let (mut shell, op) = saving();
    let effect = moved(&mut shell, aliased(op, 1, Ok(())));
    assert_eq!(shell.alias, None);
    assert_eq!(effect, reload(&shell));
    assert!(matches!(shell.main, Main::Contact(_)));
}

#[test]
fn the_list_that_is_read_again_brings_the_name() {
    let (mut shell, op) = saving();
    moved(&mut shell, aliased(op, 1, Ok(())));
    let mut line = contact(1, "Mum");
    line.chosen = Some(crate::port::chat::ContactName::chosen("Ada".to_owned()));
    moved(
        &mut shell,
        ShellEvent::Port(PortAnswer::ContactsLoaded(Ok(ContactPage {
            rows: vec![line.clone(), contact(2, "Bruno")],
            unreadable: 0,
            more: None,
        }))),
    );
    assert_eq!(shell.row(key(1)), Some(&line));
}

#[test]
fn a_save_that_failed_keeps_the_dialog_with_its_reason_and_the_same_button_tries_again() {
    for fault in [
        AliasFault::Empty,
        AliasFault::TooLong,
        AliasFault::ControlCharacter,
        AliasFault::NotAContact,
        AliasFault::Store,
        AliasFault::Closed,
        AliasFault::Unclassified,
    ] {
        let (mut shell, op) = saving();
        let effect = moved(&mut shell, aliased(op, 1, Err(fault)));
        assert_eq!(effect, ShellEffect::None, "{fault:?}");
        assert_eq!(
            shell.alias,
            Some(Alias::Asking {
                with: Subject::of(&contact(1, "Ada")),
                fault: Some(fault)
            }),
            "{fault:?}"
        );
        assert_eq!(shell.contacts.rows.len(), 2, "{fault:?}");
        let again = moved(&mut shell, save("Mum"));
        assert!(
            matches!(again, ShellEffect::SetAlias { op, .. } if op != super::op(0)),
            "{fault:?}"
        );
    }
}

#[test]
fn an_answer_nobody_waits_for_is_refused() {
    let (mut shell, op) = saving();
    assert_eq!(
        refused(&mut shell, aliased(op, 2, Ok(()))),
        Refusal::Unexpected
    );
    let mut idle = asking();
    assert_eq!(
        refused(&mut idle, aliased(super::op(0), 1, Ok(()))),
        Refusal::Unexpected
    );
}

#[test]
fn a_contact_the_list_no_longer_holds_has_no_dialog() {
    let mut shell = asking();
    let page = ContactPage {
        rows: vec![contact(2, "Bruno")],
        unreadable: 0,
        more: None,
    };
    shell.contacts.loading = true;
    moved(
        &mut shell,
        ShellEvent::Port(PortAnswer::ContactsLoaded(Ok(page))),
    );
    assert_eq!(shell.alias, None);
}

#[test]
fn a_save_whose_contact_is_gone_closes_the_dialog_whatever_the_answer() {
    let (mut shell, op) = saving();
    shell.contacts.rows.retain(|row| row.account != key(1));
    moved(&mut shell, aliased(op, 1, Err(AliasFault::NotAContact)));
    assert_eq!(shell.alias, None);
}

/// The details of Ada (1) with a name of the user's own for her.
fn named_ada() -> Shell {
    let mut shell = on_ada();
    for row in &mut shell.contacts.rows {
        if row.account == key(1) {
            row.name = ContactName::chosen("Mum".to_owned());
            row.chosen = Some(ContactName::chosen("Ada".to_owned()));
        }
    }
    shell
}

/// The press of "Remove alias" for Ada, and its operation.
fn removing() -> (Shell, Op) {
    let mut shell = named_ada();
    let effect = moved(&mut shell, user(UserEvent::RemoveAliasPressed));
    let ShellEffect::ClearAlias { op, with } = effect else {
        panic!("no removal: {effect:?}");
    };
    assert_eq!(with, key(1));
    (shell, op)
}

/// The answer of the removal for the contact `byte`.
fn cleared(op: Op, byte: u8, answer: Result<(), AliasFault>) -> ShellEvent {
    ShellEvent::Port(PortAnswer::AliasCleared {
        op,
        with: key(byte),
        answer,
    })
}

#[test]
fn remove_name_asks_nothing_and_runs_the_removal_for_that_contact_at_once() {
    let (shell, op) = removing();
    assert_eq!(shell.unalias, Unalias::Running { with: key(1), op });
    assert_eq!(shell.alias, None);
}

#[test]
fn remove_name_with_no_name_of_the_user_or_no_details_or_a_dialog_over_it_is_refused() {
    let mut plain = on_ada();
    assert_eq!(
        refused(&mut plain, user(UserEvent::RemoveAliasPressed)),
        Refusal::Unexpected
    );
    let mut home = listed();
    assert_eq!(
        refused(&mut home, user(UserEvent::RemoveAliasPressed)),
        Refusal::Unexpected
    );
    let mut covered = named_ada();
    moved(&mut covered, user(UserEvent::AliasPressed));
    assert_eq!(
        refused(&mut covered, user(UserEvent::RemoveAliasPressed)),
        Refusal::Unexpected
    );
}

#[test]
fn a_removal_that_runs_is_not_repeated() {
    let (mut shell, _) = removing();
    assert_eq!(
        refused(&mut shell, user(UserEvent::RemoveAliasPressed)),
        Refusal::Busy
    );
}

#[test]
fn a_removal_that_worked_reads_the_list_again_and_leaves_nothing_running() {
    let (mut shell, op) = removing();
    let effect = moved(&mut shell, cleared(op, 1, Ok(())));
    assert_eq!(shell.unalias, Unalias::Idle);
    assert_eq!(effect, reload(&shell));
}

#[test]
fn a_removal_that_failed_keeps_the_name_says_why_and_the_same_row_tries_again() {
    for fault in [
        AliasFault::NotAContact,
        AliasFault::Store,
        AliasFault::Closed,
        AliasFault::Unclassified,
    ] {
        let (mut shell, op) = removing();
        let effect = moved(&mut shell, cleared(op, 1, Err(fault)));
        assert_eq!(effect, ShellEffect::None, "{fault:?}");
        assert_eq!(
            shell.unalias,
            Unalias::Refused {
                with: key(1),
                fault
            },
            "{fault:?}"
        );
        let again = moved(&mut shell, user(UserEvent::RemoveAliasPressed));
        assert!(matches!(again, ShellEffect::ClearAlias { .. }), "{fault:?}");
    }
}

#[test]
fn an_answer_nobody_waits_for_is_refused_and_a_contact_that_is_gone_ends_the_removal() {
    let (mut shell, op) = removing();
    assert_eq!(
        refused(&mut shell, cleared(op, 2, Ok(()))),
        Refusal::Unexpected
    );
    shell.contacts.rows.retain(|row| row.account != key(1));
    moved(&mut shell, cleared(op, 1, Err(AliasFault::NotAContact)));
    assert_eq!(shell.unalias, Unalias::Idle);
}

#[test]
fn opening_another_contact_drops_a_refusal_of_the_removal() {
    let (mut shell, op) = removing();
    moved(&mut shell, cleared(op, 1, Err(AliasFault::Store)));
    moved(&mut shell, user(UserEvent::ContactPressed(key(2))));
    assert_eq!(shell.unalias, Unalias::Idle);
}

#[test]
fn opening_another_contact_while_a_removal_runs_keeps_it_so_its_answer_reloads_the_list() {
    let (mut shell, op) = removing();
    moved(&mut shell, user(UserEvent::ContactPressed(key(2))));
    assert_eq!(shell.unalias, Unalias::Running { with: key(1), op });
    let effect = moved(&mut shell, cleared(op, 1, Ok(())));
    assert_eq!(shell.unalias, Unalias::Idle);
    assert_eq!(effect, reload(&shell));
}
