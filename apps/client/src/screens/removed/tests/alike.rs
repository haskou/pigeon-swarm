// SPDX-License-Identifier: AGPL-3.0-only
//! The mark of two contacts with one name on a removed device.

use super::{Run, stored};
use crate::port::doubles::chat::{contact, slice};

#[test]
fn a_removed_device_marks_the_rows_and_the_head_of_a_chat_with_one_name() {
    let script = || {
        let rows = vec![contact(1, "Ada"), contact(40, "ada"), contact(3, "Bruno")];
        stored(rows, slice(Vec::new()))
    };
    let html = Run::reading(script()).html();
    assert_eq!(html.matches("class=\"account-line\"").count(), 2, "{html}");
    for groups in ["0101", "2828"] {
        let line = format!("Account <span class=\"request-number\">{groups}</span> …</span>");
        assert_eq!(html.matches(&line).count(), 1, "{html}");
    }
    let html = Run::in_chat(script(), 0).html();
    let (_, head) = html.split_once("class=\"chat-who\"").expect("the head");
    let head = head.split("</header>").next().unwrap_or_default();
    assert!(head.contains("0101"), "{head}");
    // Nothing is written on this device, so nothing is said over a composer.
    assert!(!html.contains("note-slot"), "{html}");
}
