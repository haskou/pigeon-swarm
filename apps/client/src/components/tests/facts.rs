// SPDX-License-Identifier: AGPL-3.0-only
//! The facts list: rows of a name and a value.

use dioxus::prelude::*;

use crate::components::facts::{Fact, Facts};
use crate::test_probes::{msg, render, user};

#[test]
fn each_row_is_a_name_and_its_value() {
    let html = render(|| {
        rsx! {
            Facts {
                rows: vec![
                    Fact::new(msg("Node"), user("/dns4/node.example.org/tcp/4001")),
                    Fact::new(msg("This device is protected by"), user("Password only")),
                ],
            }
        }
    });
    assert_eq!(
        html,
        "<dl class=\"facts\">\
         <div class=\"fact\"><dt class=\"fact-key\">Node</dt>\
         <dd class=\"fact-value\"><bdi>/dns4/node.example.org/tcp/4001</bdi></dd></div>\
         <div class=\"fact\"><dt class=\"fact-key\">This device is protected by</dt>\
         <dd class=\"fact-value\"><bdi>Password only</bdi></dd></div>\
         </dl>"
    );
}

#[test]
fn a_list_with_no_row_is_an_empty_list() {
    let html = render(|| rsx! { Facts { rows: Vec::new() } });
    assert_eq!(html, "<dl class=\"facts\"></dl>");
}

#[test]
fn a_row_keeps_its_two_texts() {
    let row = Fact::new(msg("Node"), user("home"));
    assert_eq!((row.key.as_str(), row.value.as_str()), ("Node", "home"));
}
