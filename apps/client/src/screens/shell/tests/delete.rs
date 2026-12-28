// SPDX-License-Identifier: AGPL-3.0-only
//! Deleting a contact in a page: the row of the details, the confirmation that
//! names the contact, and what shows after the call.

use super::details::details;
use super::{Run, changed, held, say};
use crate::model::shell::strings::delete::delete_fault;
use crate::model::shell::{Check, Main, Number, Op, Removal, Shell, Subject};
use crate::port::chat::{DeleteFault, Trust};
use crate::port::doubles::chat::{ChatCall, ChatScript, contact, key};
use crate::port::first_run::Tier;
use crate::screens::shell::handlers::ShellControl;
use crate::test_probes::{escaped, marked_parts};
use crate::text::shell::{delete as text, trust};

/// Every reason a deletion can fail.
const FAULTS: [DeleteFault; 4] = [
    DeleteFault::NotAContact,
    DeleteFault::Store,
    DeleteFault::Closed,
    DeleteFault::Unclassified,
];

/// The name of Ada in the box that says who the dialog is about.
const ADA_IN_THE_BOX: &str = "<p class=\"who-name two-lines\"><bdi>Ada</bdi></p>";

/// The details of Ada, not verified.
fn on_ada() -> Shell {
    details(Trust::NotVerified, Number::Hidden, Check::Idle)
}

/// The states of the dialog, by name, over the details of Ada.
pub(super) fn states() -> Vec<(String, Shell)> {
    let with = Subject::of(&contact(1, "Ada"));
    let asking = |fault| Removal::Asking {
        with: with.clone(),
        fault,
    };
    let mut dialogs = vec![
        ("delete asking".to_owned(), asking(None)),
        (
            "delete deleting".to_owned(),
            Removal::Deleting {
                with: with.clone(),
                op: Op::new(0),
            },
        ),
    ];
    for fault in FAULTS {
        dialogs.push((format!("delete {fault:?}"), asking(Some(fault))));
    }
    dialogs
        .into_iter()
        .map(|(name, removal)| {
            let shell = changed(on_ada(), |shell| shell.removal = Some(removal));
            (name, shell)
        })
        .collect()
}

/// The opening tag of the text button (not the cross, not the backdrop) that
/// submits the form of `control`.
fn button_of(html: &str, control: ShellControl) -> String {
    let form = format!("form=\"{}\"", control.form().expect("a fixed form"));
    html.split("<button")
        .skip(1)
        .map(|tail| tail.split('>').next().unwrap_or_default())
        .find(|tag| tag.contains(&form) && tag.contains("class=\"button "))
        .unwrap_or_else(|| panic!("no button of {control:?} in {html}"))
        .to_owned()
}

/// Whether the double saw a call to delete a contact.
fn deleted_a_contact(run: &Run) -> bool {
    run.chat
        .calls()
        .iter()
        .any(|call| matches!(call, ChatCall::DeleteContact(_)))
}

#[test]
fn the_delete_row_is_a_control_and_no_marker() {
    let run = Run::at(on_ada());
    let html = run.html();
    assert!(
        html.contains("<span class=\"details-row-title\">Delete contact</span>"),
        "{html}"
    );
    assert!(html.contains(&escaped(&say(trust::DELETE_LINE))), "{html}");
    assert!(!html.contains("shell-delete-marker"), "{html}");
    assert!(
        !marked_parts(&html).contains("Deleting a contact"),
        "{html}"
    );
    // A row of a marker would say it is unavailable and name its marker.
    assert!(
        html.contains("<button type=\"submit\" class=\"details-row\" form=\"shell-delete\">"),
        "{html}"
    );
}

#[test]
fn delete_opens_the_confirmation_with_the_contact_in_its_box_and_deletes_nothing() {
    let mut run = Run::at(on_ada());
    assert!(!run.html().contains("role=\"dialog\""));
    assert!(run.press(ShellControl::Delete));
    let html = run.html();
    assert!(html.contains("role=\"dialog\""), "{html}");
    assert!(html.contains(">Delete this contact?</h2>"), "{html}");
    assert!(
        html.contains("This removes the contact from this device, with your chat. This person can still write to you."),
        "{html}"
    );
    assert!(html.contains(ADA_IN_THE_BOX), "{html}");
    assert!(
        !deleted_a_contact(&run),
        "nothing is deleted before the confirmation"
    );
}

#[test]
fn the_safe_answer_comes_first_and_has_the_focus_and_the_danger_button_has_none() {
    let mut run = Run::at(on_ada());
    assert!(run.press(ShellControl::Delete));
    let html = run.html();
    let cancel = html
        .find(&format!(">{}</button>", say(text::CANCEL)))
        .expect("cancel");
    let confirm = html
        .find(&format!(">{}</button>", say(text::CONFIRM)))
        .expect("confirm");
    assert!(cancel < confirm, "{html}");
    assert!(button_of(&html, ShellControl::DeleteCancel).contains("autofocus"));
    let danger = button_of(&html, ShellControl::DeleteConfirm);
    assert!(!danger.contains("autofocus"), "{danger}");
    assert!(danger.contains("danger"), "{danger}");
}

#[test]
fn the_backdrop_the_cross_and_cancel_all_cancel() {
    let mut run = Run::at(on_ada());
    assert!(run.press(ShellControl::Delete));
    let html = run.html();
    // The backdrop, the cross and the Cancel button name the form of Cancel.
    let cancel = format!(
        "form=\"{}\"",
        ShellControl::DeleteCancel.form().expect("form")
    );
    assert_eq!(html.matches(&cancel).count(), 3, "{html}");
    assert!(run.press(ShellControl::DeleteCancel));
    assert_eq!(run.model().removal, None);
    assert!(!run.html().contains("role=\"dialog\""));
    assert!(!deleted_a_contact(&run));
}

#[test]
fn the_confirmation_deletes_that_contact_and_the_home_shows_without_it() {
    let mut run = Run::at(on_ada());
    assert!(run.html().contains("Ada"));
    assert!(run.press(ShellControl::Delete));
    assert!(run.press(ShellControl::DeleteConfirm));
    assert!(run.chat.calls().contains(&ChatCall::DeleteContact(key(1))));
    let model = run.model();
    assert_eq!(model.removal, None);
    assert_eq!(*model.main(), Main::Home);
    assert!(!model.holds(key(1)));
    let html = run.html();
    assert!(!html.contains("role=\"dialog\""), "{html}");
    assert!(!html.contains("Ada"), "{html}");
}

#[test]
fn a_failed_deletion_stays_on_the_confirmation_with_its_reason_and_both_buttons() {
    for fault in FAULTS {
        let script = ChatScript {
            delete_contact: Err(fault),
            ..held()
        };
        let mut run = Run::with(on_ada(), script, Some(Tier::SystemLogin));
        assert!(run.press(ShellControl::Delete));
        assert!(run.press(ShellControl::DeleteConfirm));
        let html = run.html();
        let notice = delete_fault(fault);
        assert!(
            html.contains(&escaped(&say(notice.text))),
            "{fault:?}: {html}"
        );
        assert!(html.contains(&say(text::CONFIRM)), "{fault:?}: {html}");
        assert!(html.contains(&say(text::CANCEL)), "{fault:?}: {html}");
        assert!(run.model().holds(key(1)), "{fault:?}");
        assert_eq!(
            run.model().removal,
            Some(Removal::Asking {
                with: Subject::of(&contact(1, "Ada")),
                fault: Some(fault)
            })
        );
    }
}

#[test]
fn while_it_deletes_the_button_is_off_and_the_contact_is_still_named() {
    let mut shell = on_ada();
    shell.removal = Some(Removal::Deleting {
        with: Subject::of(&contact(1, "Ada")),
        op: Op::new(0),
    });
    let html = Run::at(shell).html();
    assert!(html.contains(ADA_IN_THE_BOX), "{html}");
    assert!(
        button_of(&html, ShellControl::DeleteConfirm).contains("disabled"),
        "{html}"
    );
}

#[test]
fn a_question_about_a_contact_the_list_does_not_hold_draws_no_dialog() {
    let mut shell = on_ada();
    shell.removal = Some(Removal::Asking {
        with: Subject::of(&contact(9, "Zoe")),
        fault: None,
    });
    let html = Run::at(shell).html();
    assert!(!html.contains("role=\"dialog\""), "{html}");
}

#[test]
fn the_dialog_scrolls_inside_in_each_of_its_states() {
    for (name, shell) in states() {
        let html = Run::at(shell).html();
        assert!(html.contains("class=\"dialog scrolls\""), "{name}: {html}");
    }
}
