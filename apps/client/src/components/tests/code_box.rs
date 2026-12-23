// SPDX-License-Identifier: AGPL-3.0-only
//! The code box: the code for the eye, its spelled form for a screen reader.

use dioxus::prelude::*;

use crate::components::code_box::{CodeBox, Help};
use crate::test_probes::{msg, render, user};
use crate::text::copied::CopyAnswer;

fn code_box() -> String {
    render(|| {
        rsx! {
            CodeBox {
                label: msg("Your account number"),
                value: user("4HTD 9P2K"),
                spoken: user("four, H, T, D, nine, P, two, K"),
                spoken_lang: "en",
                help: Help::Words(msg("Write this number on the same paper as your seed.")),
            }
        }
    })
}

#[test]
fn the_code_box_shows_its_label_its_code_and_its_help() {
    assert_eq!(
        code_box(),
        "<div class=\"code-box\">\
         <span class=\"code-label\">Your account number</span>\
         <div class=\"code-value\" tabindex=\"0\" lang=\"en\" aria-label=\"four, H, T, D, nine, P, two, K\">\
         <span aria-hidden=\"true\">4HTD 9P2K</span></div>\
         <p class=\"code-help\">Write this number on the same paper as your seed.</p>\
         </div>"
    );
}

#[test]
fn the_code_is_read_on_focus_and_is_no_live_region() {
    let html = code_box();
    assert!(html.contains("tabindex=\"0\""), "{html}");
    assert!(!html.contains("aria-live"), "{html}");
    assert!(!html.contains("role=\"alert\""), "{html}");
    assert!(!html.contains("role=\"status\""), "{html}");
}

#[test]
fn a_code_box_has_no_button_unless_it_is_given_one() {
    let html = code_box();
    assert!(!html.contains("<button"), "{html}");
}

#[test]
fn a_code_with_a_button_is_one_row_and_its_answer_is_a_status_also_while_it_is_empty() {
    for (answer, said) in [
        (CopyAnswer::Nothing, ""),
        (CopyAnswer::Copied, "Copied"),
        (
            CopyAnswer::NotCopied,
            "Not copied. Select the whole ID and copy it with the keyboard.",
        ),
    ] {
        let html = render(move || {
            rsx! {
                CodeBox {
                    label: msg("Node ID"),
                    value: user("12D3 KooW"),
                    spoken: user("one, two"),
                    spoken_lang: "en",
                    help: Help::Answer(answer),
                    whole: true,
                    button: rsx! { button { "Copy" } },
                }
            }
        });
        let expected = format!(
            "<div class=\"code-box\">\
             <span class=\"code-label\">Node ID</span>\
             <div class=\"code-row\">\
             <div class=\"code-value whole\" tabindex=\"0\" lang=\"en\" aria-label=\"one, two\">\
             <span aria-hidden=\"true\">12D3 KooW</span></div>\
             <button>Copy</button></div>\
             <p class=\"code-help\" role=\"status\">{said}</p>\
             </div>"
        );
        assert_eq!(html, expected, "{answer:?}");
    }
}
