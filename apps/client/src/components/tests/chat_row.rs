// SPDX-License-Identifier: AGPL-3.0-only
//! A chat row: the submit button of its own form, with no account in the page.

use std::cell::Cell;
use std::rc::Rc;

use dioxus::prelude::*;

use crate::components::chat_row::ChatRow;
use crate::components::user_colour::UserColour;
use crate::test_probes::{Page, render, user};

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
