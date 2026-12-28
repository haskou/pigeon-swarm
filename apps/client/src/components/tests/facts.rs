// SPDX-License-Identifier: AGPL-3.0-only
//! The facts list: rows of a name and a value.

use dioxus::prelude::*;

use crate::components::facts::{Fact, Facts};
use crate::test_probes::{declarations, msg, render, rule_body, user};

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

#[test]
fn the_name_of_a_node_stands_under_its_label_as_wide_as_the_list() {
    let html = render(|| {
        rsx! { Facts { rows: vec![Fact::node(msg("Node"), user("node.example.org:4001"))] } }
    });
    assert_eq!(
        html,
        "<dl class=\"facts\">\
         <div class=\"fact under\"><dt class=\"fact-key\">Node</dt>\
         <dd class=\"fact-value\"><bdi>node.example.org:4001</bdi></dd></div>\
         </dl>"
    );
    let css = include_str!("../../../assets/app.css");
    let rule = |selector: &str| {
        let body = rule_body(css, selector).unwrap_or_else(|| panic!("no rule {selector}"));
        declarations(&body)
    };
    assert!(rule(".fact.under").contains(&"display: block".to_owned()));
    assert!(rule(".fact.under > .fact-value").contains(&"text-align: start".to_owned()));
    // A name longer than a line goes on in the next one.
    assert!(rule(".fact-value").contains(&"overflow-wrap: anywhere".to_owned()));
    assert!(rule(".note-words").contains(&"overflow-wrap: anywhere".to_owned()));
}
