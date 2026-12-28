// SPDX-License-Identifier: AGPL-3.0-only
//! The last messages in the list of a removed device.

use std::rc::Rc;

use super::Run;
use crate::port::chat::{ChatPage, Direction};
use crate::port::doubles::chat::{ChatScript, chat_row, contact};
use crate::port::previews::{PreviewStore, RunOnlyPreviews};
use crate::screens::shell::PreviewsHandle;

/// A message that is in no text of ours.
const SAID: &str = "Zorro sale a las nueve";

/// The stored chats of a removed device, with the choice `shown`.
fn reading(shown: bool) -> String {
    let previews = RunOnlyPreviews::default();
    assert_eq!(previews.keep(shown), Ok(()));
    let previews: Rc<dyn PreviewStore> = Rc::new(previews);
    let row = chat_row(contact(2, "Bruno"), Direction::Received, SAID, 1_000);
    Run::reading_over(
        ChatScript {
            chats: Ok(ChatPage {
                rows: vec![row],
                ..ChatPage::default()
            }),
            ..ChatScript::opened()
        },
        PreviewsHandle(previews),
    )
    .html()
}

#[test]
fn a_removed_device_hides_the_last_messages_as_the_open_app_does() {
    for shown in [true, false] {
        let html = reading(shown);
        assert!(html.contains("<bdi>Bruno</bdi>"), "{html}");
        assert_eq!(html.contains(SAID), shown, "{html}");
        assert_eq!(html.contains("chat-row-time"), shown, "{html}");
    }
}
