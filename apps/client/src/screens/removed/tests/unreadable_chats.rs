// SPDX-License-Identifier: AGPL-3.0-only
//! The line of a removed device on the chats it cannot read.

use super::Run;
use crate::port::chat::ChatPage;
use crate::port::doubles::chat::ChatScript;

#[test]
fn a_removed_device_says_how_many_chats_it_cannot_read() {
    for (count, line) in [
        (0, None),
        (1, Some("1 chat cannot be read on this device")),
        (2, Some("2 chats cannot be read on this device")),
    ] {
        let html = Run::reading(ChatScript {
            chats: Ok(ChatPage {
                unreadable: count,
                ..ChatPage::default()
            }),
            ..ChatScript::opened()
        })
        .html();
        let lines = html.matches("side-unreadable").count();
        assert_eq!(lines, usize::from(line.is_some()), "{html}");
        if let Some(line) = line {
            let drawn = format!("<p class=\"side-unreadable\">{line}</p>");
            assert!(html.contains(&drawn), "{html}");
        }
    }
}
