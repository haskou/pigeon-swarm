// SPDX-License-Identifier: AGPL-3.0-only
//! A chat row: the submit button of its own form, with no account in the page.

use std::cell::Cell;
use std::rc::Rc;

use dioxus::prelude::*;

use crate::components::chat_row::{ChatRow, RowLast, RowMark, RowNew, RowState, RowTime, RowTone};
use crate::components::icon::IconName;
use crate::components::user_colour::UserColour;
use crate::test_probes::{Page, msg, render, user};

#[test]
fn a_row_is_the_button_of_its_own_form() {
    let html = render(|| {
        rsx! { ChatRow { form: "chat-row-0", name: user("Ada"), open: false, onsubmit: |()| {} } }
    });
    assert_eq!(
        html,
        "<form id=\"chat-row-0\" class=\"action-form\"><button type=\"submit\" class=\"chat-row\"><span class=\"avatar avatar-40\" aria-hidden=\"true\">A</span><span class=\"chat-row-name\"><bdi>Ada</bdi></span></button></form>"
    );
}

#[test]
fn an_open_row_and_a_row_of_a_part_not_built_say_so() {
    let html = render(|| {
        rsx! {
            ChatRow {
                form: "chat-row-1",
                name: user("Ada"),
                open: true,
                onsubmit: |()| {},
                marker: "rows-marker",
            }
        }
    });
    assert!(
        html.contains(
            "class=\"chat-row open\" aria-disabled=\"true\" aria-describedby=\"rows-marker\""
        ),
        "{html}"
    );
}

#[test]
fn a_press_of_the_row_is_a_submit_that_never_navigates() {
    let pressed = Rc::new(Cell::new(0));
    let seen = Rc::clone(&pressed);
    let mut page = Page::open(move || {
        let seen = Rc::clone(&seen);
        rsx! {
            ChatRow {
                form: "chat-row-2",
                name: user("Ada"),
                open: false,
                onsubmit: move |()| seen.set(seen.get() + 1),
            }
        }
    });
    assert!(page.submit("chat-row-2", &[]));
    assert_eq!(pressed.get(), 1);
    assert_eq!(
        page.listener_kinds().into_iter().collect::<Vec<_>>(),
        ["submit"]
    );
}

#[test]
fn a_row_fills_its_avatar_with_the_colour_of_the_contact() {
    let colour = UserColour::of(&[2; 32]);
    let html = render(move || {
        rsx! { ChatRow { form: "chat-row-0", name: user("Bo"), open: false, onsubmit: |()| {}, colour } }
    });
    assert!(
        html.contains("<span class=\"avatar avatar-40\" aria-hidden=\"true\" style=\"background-color:#407e56;\">B</span><span class=\"chat-row-name\"><bdi>Bo</bdi></span>"),
        "{html}"
    );
}

#[test]
fn a_mark_is_said_before_the_name_and_drawn_on_a_line_under_it() {
    let html = render(|| {
        let mark = RowMark {
            said: rsx! {
                i { "said" }
            },
            line: rsx! {
                b { "line" }
            },
        };
        rsx! { ChatRow { form: "chat-row-0", name: user("Ada"), open: false, onsubmit: |()| {}, mark } }
    });
    assert!(
        html.contains("<span class=\"chat-row-words\"><i>said</i><span class=\"chat-row-name\"><bdi>Ada</bdi></span><b>line</b></span></button>"),
        "{html}"
    );
}

/// The row of Ada, who has a message, with an alert and `new`.
fn alert_row(new: Option<RowNew>) -> String {
    render(move || {
        let last = RowLast {
            state: None,
            preview: user("See you"),
            cut: false,
            time: RowTime {
                shown: msg("17:30"),
                spoken: None,
            },
        };
        let alert = RowState {
            icon: IconName::Alert,
            words: msg("Look here"),
            also: None,
            tone: RowTone::Warn,
        };
        rsx! {
            ChatRow {
                form: "chat-row-0",
                name: user("Ada"),
                open: false,
                onsubmit: |()| {},
                last,
                new: new.clone(),
                alert,
            }
        }
    })
}

/// The name of the contact, and how the state of the alert starts.
const NAME: &str = "<bdi>Ada</bdi></span>";
const STATE: &str = "<span class=\"chat-row-last\"><span class=\"chat-row-state warn\"><svg";

/// The end of the words of the alert.
const WORDS_END: &str =
    "<span class=\"chat-row-state-words\">Look here</span></span></span></span>";

#[test]
fn what_the_client_says_of_a_chat_stands_in_the_place_of_its_message_and_its_time() {
    let html = alert_row(Some(RowNew {
        shown: "3".to_owned(),
        spoken: msg("3 new messages"),
    }));
    assert!(html.contains("class=\"chat-row new\""), "{html}");
    let said = "<span class=\"for-assistive\">3 new messages</span>";
    assert!(html.contains(&format!("{NAME}{said}{STATE}")), "{html}");
    let number = "<span class=\"chat-row-end\"><span class=\"chat-row-new\" aria-hidden=\"true\">3</span></span>";
    let end = format!("{WORDS_END}{number}</button></form>");
    assert!(html.ends_with(&end), "{html}");
    for absent in ["See you", "17:30"] {
        assert!(!html.contains(absent), "{absent}: {html}");
    }
}

#[test]
fn a_chat_with_nothing_new_has_no_number_beside_what_the_client_says() {
    let html = alert_row(None);
    assert!(html.contains("class=\"chat-row\""), "{html}");
    assert!(html.contains(&format!("{NAME}{STATE}")), "{html}");
    let end = format!("{WORDS_END}</button></form>");
    assert!(html.ends_with(&end), "{html}");
    assert!(!html.contains("for-assistive"), "{html}");
}
