// SPDX-License-Identifier: AGPL-3.0-only
//! The bullet list.

use dioxus::prelude::*;

use crate::components::bullets::Bullets;
use crate::test_probes::render;

#[test]
fn each_item_is_a_dot_and_its_sentence_in_order() {
    let html = render(|| {
        rsx! {
            Bullets {
                items: vec![
                    "Find a private place.".to_owned(),
                    "Have a pen and paper ready.".to_owned(),
                ],
            }
        }
    });
    assert_eq!(
        html,
        "<ul class=\"bullets\">\
         <li class=\"bullet\"><span class=\"bullet-dot\" aria-hidden=\"true\"></span>\
         <span class=\"bullet-text\">Find a private place.</span></li>\
         <li class=\"bullet\"><span class=\"bullet-dot\" aria-hidden=\"true\"></span>\
         <span class=\"bullet-text\">Have a pen and paper ready.</span></li>\
         </ul>"
    );
}

#[test]
fn a_list_with_no_item_is_an_empty_list() {
    let html = render(|| rsx! { Bullets { items: Vec::new() } });
    assert_eq!(html, "<ul class=\"bullets\"></ul>");
}
