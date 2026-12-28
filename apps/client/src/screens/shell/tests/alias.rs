// SPDX-License-Identifier: AGPL-3.0-only
//! The alias of a contact in a page: the row of the details, the dialog that
//! names the contact and says that only the user sees the alias, and what
//! shows after the call.

use super::details::details;
use super::{Run, changed, held, open_with, say};
use crate::model::shell::strings::alias::{AliasPlaced, alias_fault, remove_fault};
use crate::model::shell::{Alias, Check, Details, Main, Number, Op, Shell, Subject, Unalias};
use crate::port::chat::{AliasFault, ContactLine, ContactName, ContactPage, LocalNameText, Trust};
use crate::port::doubles::chat::{ChatCall, ChatScript, account_number, contact, key, me};
use crate::port::first_run::Tier;
use crate::screens::shell::handlers::{FieldForm, ShellControl};
use crate::test_probes::{assert_name_shows_text, declarations, escaped, marked_parts, rule_body};
use crate::text::shell::alias as text;

/// Every reason a save can fail.
const FAULTS: [AliasFault; 7] = [
    AliasFault::Empty,
    AliasFault::TooLong,
    AliasFault::ControlCharacter,
    AliasFault::NotAContact,
    AliasFault::Store,
    AliasFault::Closed,
    AliasFault::Unclassified,
];

/// The name of Ada in the box that says who the dialog is about.
const ADA_IN_THE_BOX: &str = "<p class=\"who-name two-lines\"><bdi>Ada</bdi></p>";

/// The name Ada chose, under an alias.
const ADA_WITHOUT_THE_ALIAS: &str = "<p class=\"labelled-name\"><span class=\"labelled-name-label\">Name without your alias</span> <bdi>Ada</bdi></p>";

/// The details of Ada, not verified.
pub(super) fn on_ada() -> Shell {
    details(Trust::NotVerified, Number::Hidden, Check::Idle)
}

/// The states of the dialog, by name.
pub(super) fn states() -> Vec<(String, Shell)> {
    let with = Subject::of(&contact(1, "Ada"));
    let asking = |fault| Alias::Asking {
        with: with.clone(),
        fault,
    };
    let mut dialogs = vec![
        ("alias asking".to_owned(), asking(None)),
        (
            "alias saving".to_owned(),
            Alias::Saving {
                with: with.clone(),
                op: Op::new(0),
            },
        ),
    ];
    for fault in FAULTS {
        dialogs.push((format!("alias {fault:?}"), asking(Some(fault))));
    }
    dialogs
        .into_iter()
        .map(|(name, alias)| (name, over_ada(alias)))
        .collect()
}

/// The dialog `alias` over the details of Ada, from where it opens.
pub(super) fn over_ada(alias: Alias) -> Shell {
    changed(on_ada(), |shell| shell.alias = Some(alias))
}

/// Submits the alias form with `typed`.
fn save(run: &mut Run, typed: &str) -> bool {
    let form = FieldForm::Alias;
    run.page.submit(form.form(), &[(form.field(), typed)])
}

/// The aliases the double saw.
fn saved_aliases(run: &Run) -> Vec<(crate::port::chat::AccountKey, LocalNameText)> {
    run.chat
        .calls()
        .into_iter()
        .filter_map(|call| match call {
            ChatCall::SetAlias(account, name) => Some((account, name)),
            _ => None,
        })
        .collect()
}

/// The opening tag of the text button (not the cross, not the backdrop) that
/// submits the form `form`.
fn button_of(html: &str, form: &str) -> String {
    let form = format!("form=\"{form}\"");
    html.split("<button")
        .skip(1)
        .map(|tail| tail.split('>').next().unwrap_or_default())
        .find(|tag| tag.contains(&form) && tag.contains("class=\"button "))
        .unwrap_or_else(|| panic!("no button of {form} in {html}"))
        .to_owned()
}

#[test]
fn the_alias_row_is_a_control_and_no_marker() {
    let run = Run::at(on_ada());
    let html = run.html();
    assert!(html.contains("Set alias"), "{html}");
    assert!(html.contains(&escaped(&say(text::SET_LINE))), "{html}");
    assert!(!html.contains("shell-alias-marker"), "{html}");
    assert!(
        marked_parts(&html)
            .iter()
            .all(|part| !part.contains("lias"))
    );
    assert!(
        html.contains("<button type=\"submit\" class=\"details-row\" form=\"shell-alias-set\">"),
        "{html}"
    );
}

#[test]
fn alias_opens_the_dialog_with_the_contact_in_its_box_and_saves_nothing() {
    let mut run = Run::at(on_ada());
    assert!(!run.html().contains("role=\"dialog\""));
    assert!(run.press(ShellControl::SetAlias));
    let html = run.html();
    assert!(html.contains("role=\"dialog\""), "{html}");
    assert!(html.contains(">Set alias</h2>"), "{html}");
    assert!(html.contains(ADA_IN_THE_BOX), "{html}");
    assert!(html.contains(&say(text::FIELD)), "{html}");
    assert!(
        html.contains("Only you see this. It changes nothing for anyone else."),
        "{html}"
    );
    assert!(html.contains(&say(text::CANCEL)), "{html}");
    assert!(html.contains(&say(text::SAVE)), "{html}");
    assert!(
        saved_aliases(&run).is_empty(),
        "nothing is saved before Save"
    );
}

#[test]
fn the_field_holds_the_name_shown_now_and_has_the_focus() {
    let mut run = Run::at(on_ada());
    assert!(run.press(ShellControl::SetAlias));
    let html = run.html();
    let input = html
        .split("<input")
        .nth(1)
        .and_then(|tail| tail.split('>').next())
        .unwrap_or_else(|| panic!("no input in {html}"));
    assert!(input.contains("autofocus"), "{input}");
    assert!(input.contains("name=\"name\""), "{input}");
    assert!(input.contains("value=\"Ada\""), "{input}");
}

#[test]
fn a_contact_with_no_name_of_its_own_starts_with_an_empty_field() {
    let row = ContactLine {
        name: ContactName::unnamed(&account_number(1)),
        ..contact(1, "x")
    };
    let mut shell = open_with(me("Sam", "sam"), vec![row], 0);
    *shell.main_mut() = Main::Contact(Details::of(key(1)));
    let mut run = Run::at(shell);
    assert!(run.press(ShellControl::SetAlias));
    let html = run.html();
    let input = html
        .split("<input")
        .nth(1)
        .and_then(|tail| tail.split('>').next())
        .unwrap_or_else(|| panic!("no input in {html}"));
    assert!(!input.contains("value="), "{input}");
}

#[test]
fn the_safe_answer_comes_first_and_save_is_the_primary_button() {
    let mut run = Run::at(on_ada());
    assert!(run.press(ShellControl::SetAlias));
    let html = run.html();
    let cancel = html
        .find(&format!(">{}</button>", say(text::CANCEL)))
        .expect("cancel");
    let confirm = html
        .find(&format!(">{}</button>", say(text::SAVE)))
        .expect("save");
    assert!(cancel < confirm, "{html}");
    let primary = button_of(&html, FieldForm::Alias.form());
    assert!(primary.contains("primary"), "{primary}");
    let ghost = button_of(&html, ShellControl::AliasCancel.form().expect("form"));
    assert!(ghost.contains("ghost"), "{ghost}");
}

#[test]
fn the_backdrop_the_cross_and_cancel_all_cancel() {
    let mut run = Run::at(on_ada());
    assert!(run.press(ShellControl::SetAlias));
    let html = run.html();
    let cancel = format!(
        "form=\"{}\"",
        ShellControl::AliasCancel.form().expect("form")
    );
    assert_eq!(html.matches(&cancel).count(), 3, "{html}");
    assert!(run.press(ShellControl::AliasCancel));
    assert_eq!(run.model().alias, None);
    assert!(!run.html().contains("role=\"dialog\""));
    assert!(saved_aliases(&run).is_empty(), "nothing is saved");
}

#[test]
fn save_aliases_that_contact_with_the_alias_without_its_spaces_and_shows_it() {
    let line = ContactLine {
        name: ContactName::chosen("Mum".to_owned()),
        chosen: Some(ContactName::chosen("Ada".to_owned())),
        ..contact(1, "x")
    };
    let script = ChatScript {
        contacts: Ok(ContactPage {
            rows: vec![line, contact(2, "Bruno")],
            unreadable: 0,
            more: None,
        }),
        ..held()
    };
    let mut run = Run::with(on_ada(), script, Some(Tier::SystemLogin));
    assert!(run.press(ShellControl::SetAlias));
    assert!(save(&mut run, "  Mum "));
    assert_eq!(
        saved_aliases(&run),
        vec![(key(1), LocalNameText::new("Mum".to_owned()))]
    );
    assert_eq!(run.model().alias, None);
    let html = run.html();
    assert!(!html.contains("role=\"dialog\""), "{html}");
    assert!(
        html.contains("<h2 class=\"details-name\"><bdi>Mum</bdi></h2>"),
        "{html}"
    );
    assert!(html.contains(ADA_WITHOUT_THE_ALIAS), "{html}");
}

#[test]
fn a_contact_with_no_name_of_the_user_shows_no_second_name() {
    let html = Run::at(on_ada()).html();
    assert!(
        html.contains("<h2 class=\"details-name\"><bdi>Ada</bdi></h2>"),
        "{html}"
    );
    assert!(!html.contains("labelled-name"), "{html}");
}

#[test]
fn a_text_with_nothing_in_it_makes_no_call_and_says_why_under_the_field() {
    let mut run = Run::at(on_ada());
    assert!(run.press(ShellControl::SetAlias));
    assert!(save(&mut run, "   "));
    assert!(saved_aliases(&run).is_empty(), "nothing is saved");
    let html = run.html();
    let AliasPlaced::Help(help) = alias_fault(AliasFault::Empty) else {
        panic!("a help line");
    };
    assert!(html.contains(&escaped(&say(help))), "{html}");
    assert!(html.contains("field error"), "{html}");
}

#[test]
fn a_failed_save_stays_on_the_dialog_with_its_own_reason_and_both_buttons() {
    for fault in FAULTS {
        let script = ChatScript {
            alias: Err(fault),
            ..held()
        };
        let mut run = Run::with(on_ada(), script, Some(Tier::SystemLogin));
        assert!(run.press(ShellControl::SetAlias));
        assert!(save(&mut run, "Mum"));
        let html = run.html();
        match alias_fault(fault) {
            AliasPlaced::Help(help) => {
                assert!(html.contains(&escaped(&say(help))), "{fault:?}: {html}");
                assert!(html.contains("field error"), "{fault:?}: {html}");
            }
            AliasPlaced::Note(notice) => {
                assert!(
                    html.contains(&escaped(&say(notice.text))),
                    "{fault:?}: {html}"
                );
                assert!(
                    html.contains(&escaped(&say(notice.title))),
                    "{fault:?}: {html}"
                );
            }
        }
        assert!(html.contains(&say(text::SAVE)), "{fault:?}: {html}");
        assert!(html.contains(&say(text::CANCEL)), "{fault:?}: {html}");
        assert_eq!(
            run.model().alias,
            Some(Alias::Asking {
                with: Subject::of(&contact(1, "Ada")),
                fault: Some(fault)
            })
        );
        assert!(run.model().holds(key(1)), "{fault:?}");
    }
}

#[test]
fn the_reasons_say_different_things() {
    let mut said = Vec::new();
    for fault in FAULTS {
        let words = match alias_fault(fault) {
            AliasPlaced::Help(help) => say(help),
            AliasPlaced::Note(notice) => format!("{} {}", say(notice.title), say(notice.text)),
        };
        said.push(words);
    }
    // The store, the unclassified fault and nothing else share their words.
    said.sort();
    said.dedup();
    assert_eq!(said.len(), FAULTS.len() - 1, "{said:?}");
}

#[test]
fn while_it_saves_the_button_is_off_and_the_contact_is_still_named() {
    let mut shell = on_ada();
    shell.alias = Some(Alias::Saving {
        with: Subject::of(&contact(1, "Ada")),
        op: Op::new(0),
    });
    let html = Run::at(shell).html();
    assert!(html.contains(ADA_IN_THE_BOX), "{html}");
    assert!(
        button_of(&html, FieldForm::Alias.form()).contains("disabled"),
        "{html}"
    );
}

#[test]
fn a_question_about_a_contact_the_list_does_not_hold_draws_no_dialog() {
    let mut shell = on_ada();
    shell.alias = Some(Alias::Asking {
        with: Subject::of(&contact(9, "Zoe")),
        fault: None,
    });
    let html = Run::at(shell).html();
    assert!(!html.contains("role=\"dialog\""), "{html}");
}

/// The details of a contact drawn with the rows `row`, and the dialog of its
/// alias in the state `alias` when given.
fn drawn(row: ContactLine, alias: Option<Alias>) -> String {
    let mut shell = open_with(me("Sam", "sam"), vec![row], 0);
    *shell.main_mut() = Main::Contact(Details::of(key(1)));
    shell.alias = alias;
    Run::at(shell).html()
}

#[test]
fn the_name_the_user_gave_shows_a_payload_as_text_in_the_details_and_the_dialog() {
    type Open = fn(Subject) -> Alias;
    let states: [Option<Open>; 4] = [
        None,
        Some(|with| Alias::Asking { with, fault: None }),
        Some(|with| Alias::Asking {
            with,
            fault: Some(AliasFault::Store),
        }),
        Some(|with| Alias::Saving {
            with,
            op: Op::new(0),
        }),
    ];
    for alias in states {
        assert_name_shows_text(|payload| {
            let row = ContactLine {
                name: ContactName::chosen(payload.to_owned()),
                chosen: Some(ContactName::chosen("Ada".to_owned())),
                ..contact(1, "x")
            };
            drawn(row.clone(), alias.map(|alias| alias(Subject::of(&row))))
        });
    }
}

#[test]
fn the_name_the_contact_chose_shows_a_payload_as_text_beside_the_name_of_the_user() {
    assert_name_shows_text(|payload| {
        let row = ContactLine {
            chosen: Some(ContactName::chosen(payload.to_owned())),
            ..contact(1, "Mum")
        };
        drawn(row, None)
    });
}

#[test]
fn the_box_of_the_dialog_shows_the_name_the_contact_is_shown_by() {
    let row = ContactLine {
        chosen: Some(ContactName::chosen("Ada".to_owned())),
        ..contact(1, "Mum")
    };
    let asking = Alias::Asking {
        with: Subject::of(&row),
        fault: None,
    };
    let html = drawn(row, Some(asking));
    let dialog = &html[html.find("role=\"dialog\"").expect("a dialog")..];
    assert!(
        dialog.contains(
            "<p class=\"who-label\">Shown as</p><p class=\"who-name two-lines\"><bdi>Mum</bdi></p>"
        ),
        "{dialog}"
    );
    assert!(!dialog.contains("<bdi>Ada</bdi>"), "{dialog}");
}

/// The details of Ada under the name "Mum", with the name Ada chose beside it.
fn named_ada() -> Shell {
    let row = ContactLine {
        name: ContactName::chosen("Mum".to_owned()),
        chosen: Some(ContactName::chosen("Ada".to_owned())),
        ..contact(1, "x")
    };
    let mut shell = open_with(me("Sam", "sam"), vec![row], 0);
    *shell.main_mut() = Main::Contact(Details::of(key(1)));
    shell
}

#[test]
fn remove_name_is_a_row_only_while_a_name_of_the_user_is_set_and_holds_no_name() {
    let html = Run::at(named_ada()).html();
    assert!(
        html.contains("<button type=\"submit\" class=\"details-row\" form=\"shell-remove-alias\">"),
        "{html}"
    );
    assert!(html.contains(&say(text::REMOVE)), "{html}");
    assert!(
        html.contains("Shows the contact without your alias"),
        "{html}"
    );
    let plain = Run::at(on_ada()).html();
    assert!(!plain.contains("shell-remove-alias"), "{plain}");
    assert!(!plain.contains(&say(text::REMOVE)), "{plain}");
}

#[test]
fn remove_name_acts_at_once_and_the_name_the_contact_chose_shows_again() {
    let script = ChatScript {
        contacts: Ok(ContactPage {
            rows: vec![contact(1, "Ada")],
            unreadable: 0,
            more: None,
        }),
        ..held()
    };
    let mut run = Run::with(named_ada(), script, Some(Tier::SystemLogin));
    assert!(run.press(ShellControl::RemoveAlias));
    assert!(
        run.chat.calls().contains(&ChatCall::ClearAlias(key(1))),
        "{:?}",
        run.chat.calls()
    );
    assert!(!run.html().contains("role=\"dialog\""), "no question first");
    let html = run.html();
    assert!(
        html.contains("<h2 class=\"details-name\"><bdi>Ada</bdi></h2>"),
        "{html}"
    );
    assert!(!html.contains("Name without your alias"), "{html}");
    assert!(!html.contains("shell-remove-alias"), "{html}");
}

#[test]
fn a_failed_removal_keeps_the_name_and_says_why_in_words_of_its_own() {
    for fault in [
        AliasFault::NotAContact,
        AliasFault::Store,
        AliasFault::Closed,
        AliasFault::Unclassified,
    ] {
        let script = ChatScript {
            unalias: Err(fault),
            ..held()
        };
        let mut run = Run::with(named_ada(), script, Some(Tier::SystemLogin));
        assert!(run.press(ShellControl::RemoveAlias));
        let html = run.html();
        let notice = remove_fault(fault);
        assert!(
            html.contains(&escaped(&say(notice.text))),
            "{fault:?}: {html}"
        );
        assert!(
            html.contains("Name without your alias"),
            "{fault:?}: {html}"
        );
        assert!(html.contains(&say(text::REMOVE)), "{fault:?}: {html}");
        assert!(matches!(run.model().unalias, Unalias::Refused { .. }));
    }
}

#[test]
fn a_long_name_stays_inside_the_dialog() {
    let long = "W".repeat(128);
    let mut shell = open_with(me("Sam", "sam"), vec![contact(1, &long)], 0);
    *shell.main_mut() = Main::Contact(Details::of(key(1)));
    let mut run = Run::at(shell);
    assert!(run.press(ShellControl::SetAlias));
    let html = run.html();
    assert!(
        html.contains(&format!(
            "<p class=\"who-name two-lines\"><bdi>{long}</bdi></p>"
        )),
        "{html}"
    );
    // The name has no space: only this rule breaks it at the edge of its box.
    // What is inside a dialog or the details inherits it.
    let sheet = include_str!("../../../../assets/app.css");
    for place in [".dialog-body", ".details"] {
        let rule = rule_body(sheet, place).unwrap_or_default();
        assert!(
            declarations(&rule).contains(&"overflow-wrap: anywhere".to_owned()),
            "{place}: {rule}"
        );
    }
}

#[test]
fn the_dialog_scrolls_inside_in_each_of_its_states() {
    for (name, shell) in states() {
        let html = Run::at(shell).html();
        assert!(html.contains("class=\"dialog scrolls\""), "{name}: {html}");
    }
}
