// SPDX-License-Identifier: AGPL-3.0-only
//! The notices of the main pane: an open that failed, and the messages from
//! senders this device cannot name yet.

use dioxus::prelude::*;

use super::Fixed;
use super::handlers::ShellControl;
use crate::components::action::ActionButton;
use crate::components::button::ButtonKind;
use crate::components::texts::texts;
use crate::components::untrusted::MessageBody;
use crate::model::shell::Link;
use crate::model::shell::link::can_retry;
use crate::model::shell::strings::{REQUESTS, UNNAMED, start_fault};
use crate::port::chat::MessageText;
use crate::screens::first_run::{NoticeBox, Unbuilt};
use crate::text::UserText;
use crate::text::common::words;

/// The notice of an open that failed, with "Try again" where a new open can
/// mend it.
#[component]
pub fn OpenNotice(link: Link) -> Element {
    let Link::OpenFailed(fault) = link else {
        return rsx! {};
    };
    rsx! {
        div { class: "shell-notice",
            NoticeBox { notice: start_fault(fault) }
            if can_retry(fault) {
                ActionButton {
                    form: ShellControl::RetryStart.form().unwrap_or_default(),
                    kind: ButtonKind::Neutral,
                    label: texts().plain(words::TRY_AGAIN),
                }
                Fixed { control: ShellControl::RetryStart }
            }
        }
    }
}

/// The messages from senders this device cannot name yet, newest last.
#[component]
pub fn UnnamedNotice(messages: Vec<MessageText>) -> Element {
    if messages.is_empty() {
        return rsx! {};
    }
    rsx! {
        div { class: "shell-notice",
            NoticeBox { notice: UNNAMED }
            // Not built yet: accept a first message.
            Unbuilt { part: REQUESTS }
            for message in messages {
                MessageBody { text: UserText::new(message.as_text().to_owned()) }
            }
        }
    }
}
