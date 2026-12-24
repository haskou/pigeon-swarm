// SPDX-License-Identifier: AGPL-3.0-only
//! The row that offers a step: its words, then what the screen puts beside them.

use dioxus::prelude::*;

use crate::components::offer::OfferRow;
use crate::test_probes::{msg, render};

#[test]
fn an_offer_shows_its_title_its_text_and_then_the_button() {
    let html = render(|| {
        rsx! {
            OfferRow { title: msg("Delete it"), text: msg("It asks first."),
                button { "Delete" }
            }
        }
    });
    assert_eq!(
        html,
        "<div class=\"below-form offer-row\"><div class=\"offer-words\">\
         <p class=\"settings-card-strong\">Delete it</p>\
         <p class=\"note-text\">It asks first.</p></div>\
         <button>Delete</button></div>"
    );
}
