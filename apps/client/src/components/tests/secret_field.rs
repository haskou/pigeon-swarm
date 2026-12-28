// SPDX-License-Identifier: AGPL-3.0-only
//! The secret field: masked, with the opt-outs before and after Show; Show
//! and Hide carry no value; Copy and Cut are stopped.

use std::cell::Cell;
use std::rc::Rc;

use dioxus::core::Mutation;
use dioxus::html::{SerializedClipboardData, SerializedToggleData};
use dioxus::prelude::*;

use crate::components::field::FieldState;
use crate::components::secret_field::{SecretField, SecretShape};
use crate::test_probes::{Page, msg, render};

/// The attributes that switch off spell checking, correction, capitalisation,
/// suggestions, inline writing suggestions and the fill of password managers.
const OPT_OUTS: [&str; 9] = [
    "autocomplete=\"off\"",
    "autocapitalize=\"none\"",
    "autocorrect=\"off\"",
    "spellcheck=\"false\"",
    "data-1p-ignore=\"true\"",
    "data-lpignore=\"true\"",
    "data-bwignore=\"true\"",
    "data-form-type=\"other\"",
    "writingsuggestions=\"false\"",
];

fn password(revealed: bool) -> String {
    render(move || {
        rsx! {
            SecretField {
                name: "password",
                label: msg("Password"),
                shape: SecretShape::Password,
                revealed,
                reveal_name: msg("Show password"),
                ontoggle: |()| {},
            }
        }
    })
}

fn answer(revealed: bool, state: FieldState) -> String {
    render(move || {
        rsx! {
            SecretField {
                name: "group-answer",
                label: msg("Group 7"),
                shape: SecretShape::GroupAnswer,
                revealed,
                reveal_name: msg("Show group"),
                ontoggle: |()| {},
                placeholder: msg("4 or 5 characters"),
                help: msg("Type the 4 letters or digits of the group."),
                state,
            }
        }
    })
}

#[test]
fn a_secret_field_is_masked_until_the_user_asks() {
    let html = password(false);
    assert!(html.contains("type=\"password\""), "{html}");
    assert!(!html.contains("type=\"text\""), "{html}");
    assert!(html.contains(">Show</summary>"), "{html}");
}

#[test]
fn a_revealed_secret_field_is_a_text_field_with_hide() {
    let html = password(true);
    assert!(html.contains("type=\"text\""), "{html}");
    assert!(!html.contains("type=\"password\""), "{html}");
    assert!(html.contains(">Hide</summary>"), "{html}");
}

#[test]
fn the_opt_outs_are_set_before_show() {
    for html in [password(false), answer(false, FieldState::Ready)] {
        for attribute in OPT_OUTS {
            assert!(html.contains(attribute), "{attribute} missing in {html}");
        }
    }
}

#[test]
fn the_opt_outs_stay_set_after_show() {
    for html in [password(true), answer(true, FieldState::Ready)] {
        for attribute in OPT_OUTS {
            assert!(html.contains(attribute), "{attribute} missing in {html}");
        }
    }
}

#[test]
fn a_secret_field_is_always_required() {
    for html in [
        password(false),
        password(true),
        answer(false, FieldState::Ready),
    ] {
        assert!(html.contains("required=true"), "{html}");
    }
}

#[test]
fn a_password_has_no_shape_the_webview_checks() {
    let html = password(false);
    assert!(!html.contains("pattern="), "{html}");
    assert!(!html.contains("minlength="), "{html}");
    assert!(!html.contains("maxlength="), "{html}");
}

#[test]
fn the_group_answer_is_four_or_five_letters_or_digits_for_the_webview() {
    for revealed in [false, true] {
        let html = answer(revealed, FieldState::Ready);
        assert!(html.contains("minlength=\"4\""), "{html}");
        // The field would cut a longer answer to one of the right shape.
        assert!(!html.contains("maxlength"), "{html}");
        assert!(html.contains("pattern=\"[0-9A-Za-z]{4,5}\""), "{html}");
    }
}

#[test]
fn the_shape_the_webview_checks_is_a_group_with_or_without_its_check_letter() {
    // The literals of the shape follow the two numbers of the seed group.
    let shortest = crate::secret::GROUP_CHARACTERS;
    let longest = crate::secret::GROUP_WITH_CHECK_LETTER;
    assert_eq!(
        SecretShape::GroupAnswer.shortest(),
        Some(shortest.to_string().as_str())
    );
    assert_eq!(
        SecretShape::GroupAnswer.pattern(),
        Some(format!("[0-9A-Za-z]{{{shortest},{longest}}}").as_str())
    );
}

#[test]
fn a_secret_field_never_carries_a_value_in_its_markup() {
    for html in [
        password(false),
        password(true),
        answer(false, FieldState::Ready),
        answer(true, FieldState::Error),
        answer(false, FieldState::Disabled),
    ] {
        assert!(!html.contains("value="), "{html}");
    }
}

#[test]
fn the_show_control_has_a_fixed_name() {
    for revealed in [false, true] {
        let html = password(revealed);
        assert!(html.contains("aria-label=\"Show password\""), "{html}");
    }
}

#[test]
fn the_help_line_describes_the_input() {
    let html = answer(false, FieldState::Ready);
    assert!(
        html.contains("aria-describedby=\"help-group-answer\""),
        "{html}"
    );
    assert!(
        html.contains(
            "<p class=\"field-help\" id=\"help-group-answer\">Type the 4 letters or digits of the group.</p>"
        ),
        "{html}"
    );
    assert!(html.contains("placeholder=\"4 or 5 characters\""), "{html}");
}

#[test]
fn a_secret_field_with_an_error_has_the_error_class() {
    let html = answer(false, FieldState::Error);
    assert!(html.starts_with("<div class=\"field error\">"), "{html}");
    assert!(html.contains("<details class=\"reveal\">"), "{html}");
}

#[test]
fn a_disabled_secret_field_takes_no_text_and_has_no_show_control() {
    let html = answer(false, FieldState::Disabled);
    assert!(html.starts_with("<div class=\"field disabled\">"), "{html}");
    assert!(html.contains("disabled=true"), "{html}");
    assert!(!html.contains("<details"), "{html}");
}

#[test]
fn a_secret_field_listens_for_toggle_copy_and_cut_only() {
    let page = Page::open(|| {
        rsx! {
            SecretField {
                name: "password",
                label: msg("Password"),
                shape: SecretShape::Password,
                revealed: false,
                reveal_name: msg("Show password"),
                ontoggle: |()| {},
            }
        }
    });
    assert_eq!(
        page.listener_kinds().into_iter().collect::<Vec<_>>(),
        ["copy", "cut", "toggle"]
    );
}

/// A page with one password field whose Show flag lives in the test.
fn page_with_flag(revealed: &Rc<Cell<bool>>, toggles: &Rc<Cell<u32>>) -> Page {
    let revealed = Rc::clone(revealed);
    let toggles = Rc::clone(toggles);
    Page::open(move || {
        let toggles = Rc::clone(&toggles);
        rsx! {
            SecretField {
                name: "password",
                label: msg("Password"),
                shape: SecretShape::Password,
                revealed: revealed.get(),
                reveal_name: msg("Show password"),
                ontoggle: move |()| toggles.set(toggles.get() + 1),
            }
        }
    })
}

#[test]
fn show_calls_the_handler_once_with_no_data() {
    let revealed = Rc::new(Cell::new(false));
    let toggles = Rc::new(Cell::new(0));
    let mut page = page_with_flag(&revealed, &toggles);
    page.send("toggle", 0, SerializedToggleData {});
    assert_eq!(toggles.get(), 1);
}

#[test]
fn copy_is_stopped_on_a_secret_field() {
    let revealed = Rc::new(Cell::new(true));
    let toggles = Rc::new(Cell::new(0));
    let mut page = page_with_flag(&revealed, &toggles);
    assert!(page.send("copy", 0, SerializedClipboardData {}));
    assert_eq!(toggles.get(), 0);
}

#[test]
fn cut_is_stopped_on_a_secret_field() {
    let revealed = Rc::new(Cell::new(true));
    let toggles = Rc::new(Cell::new(0));
    let mut page = page_with_flag(&revealed, &toggles);
    assert!(page.send("cut", 0, SerializedClipboardData {}));
    assert_eq!(toggles.get(), 0);
}

#[test]
fn show_changes_the_type_of_the_field_and_keeps_the_field() {
    let revealed = Rc::new(Cell::new(false));
    let read = Rc::clone(&revealed);
    let mut page = Page::open(move || {
        let flip = Rc::clone(&read);
        rsx! {
            SecretField {
                name: "password",
                label: msg("Password"),
                shape: SecretShape::Password,
                revealed: read.get(),
                reveal_name: msg("Show password"),
                ontoggle: move |()| flip.set(!flip.get()),
            }
        }
    });
    page.send("toggle", 0, SerializedToggleData {});
    assert!(revealed.get());
    let edits = page.redraw();
    assert!(
        edits
            .iter()
            .any(|edit| matches!(edit, Mutation::SetAttribute { name, .. } if *name == "type")),
        "{edits:?}"
    );
    // A replaced input would ask for its listeners again, and would be empty.
    assert_eq!(page.listener_count("copy"), 1);
    assert_eq!(page.listener_count("cut"), 1);
    assert_eq!(page.listener_count("toggle"), 1);
    assert!(page.html().contains("type=\"text\""), "{}", page.html());
}

#[test]
fn a_new_key_of_the_show_control_gives_a_new_control_beside_the_same_field() {
    let key = Rc::new(Cell::new(0_u64));
    let read = Rc::clone(&key);
    let mut page = Page::open(move || {
        rsx! {
            SecretField {
                name: "password",
                label: msg("Password"),
                shape: SecretShape::Password,
                revealed: false,
                reveal_name: msg("Show password"),
                ontoggle: |()| {},
                shows: read.get(),
            }
        }
    });
    page.redraw();
    assert_eq!(page.listener_count("toggle"), 1);
    key.set(1);
    page.redraw();
    assert_eq!(page.listener_count("toggle"), 2);
    // The field was not made again.
    assert_eq!(page.listener_count("copy"), 1);
    // The control opens closed: the page never writes `open`.
    assert!(!page.html().contains(" open"), "{}", page.html());
}

#[test]
fn a_whole_seed_has_no_shape_the_webview_checks() {
    // The account library is the one reader of a seed.
    assert_eq!(SecretShape::WholeSeed.shortest(), None);
    assert_eq!(SecretShape::WholeSeed.pattern(), None);
}

#[test]
fn a_note_of_the_screen_describes_the_input_after_the_help_line() {
    let field = |help: Option<&'static str>, notes: Option<&'static str>| {
        render(move || {
            rsx! {
                SecretField {
                    name: "recovery-seed",
                    label: msg("Recovery seed"),
                    shape: SecretShape::WholeSeed,
                    revealed: false,
                    reveal_name: msg("Show the recovery seed"),
                    ontoggle: |()| {},
                    help: help.map(msg),
                    notes,
                }
            }
        })
    };
    for (help, notes, described) in [
        (
            Some("Help"),
            Some("notes"),
            Some("help-recovery-seed notes"),
        ),
        (Some("Help"), None, Some("help-recovery-seed")),
        (None, Some("notes"), Some("notes")),
        (None, None, None),
    ] {
        let html = field(help, notes);
        match described {
            Some(ids) => assert!(
                html.contains(&format!("aria-describedby=\"{ids}\"")),
                "{html}"
            ),
            None => assert!(!html.contains("aria-describedby"), "{html}"),
        }
    }
}

#[test]
fn a_secret_field_asks_for_the_focus_only_where_the_screen_says_so() {
    let unsaid = render(|| {
        rsx! {
            SecretField {
                name: "recovery-seed",
                label: msg("Recovery seed"),
                shape: SecretShape::WholeSeed,
                revealed: false,
                reveal_name: msg("Show the recovery seed"),
                ontoggle: |()| {},
            }
        }
    });
    assert!(!unsaid.contains("autofocus"), "{unsaid}");
    let said = render(|| {
        rsx! {
            SecretField {
                name: "recovery-seed",
                label: msg("Recovery seed"),
                shape: SecretShape::WholeSeed,
                revealed: false,
                reveal_name: msg("Show the recovery seed"),
                ontoggle: |()| {},
                autofocus: true,
            }
        }
    });
    assert_eq!(said.matches("autofocus=true").count(), 1, "{said}");
}
