// SPDX-License-Identifier: AGPL-3.0-only
//! The unlock when the state of this device, or the notices about the devices
//! of the account, cannot be read: the account does not open. Both are read
//! again, or the account is locked.

use dioxus::prelude::*;

use super::Act;
use super::handlers::Control;
use crate::components::action::ActionButton;
use crate::components::button::ButtonKind;
use crate::components::gate::{Footer, GateAlert, GateCard, GateText, GateWidth};
use crate::components::texts::texts;
use crate::port::notices::Unread;
use crate::screens::notices::retry_label;
use crate::text::common::words as common;
use crate::text::notices::unreadable;
use crate::text::removed::state;
use crate::text::shell::side;

/// The card about `unread`. During the new read (`reading`) both buttons are
/// off.
#[component]
pub fn DevicesNotRead(unread: Unread, reading: bool) -> Element {
    let words = texts();
    let (title, text, retry) = match unread {
        Unread::State => (state::TITLE, state::TEXT, words.plain(common::TRY_AGAIN)),
        Unread::Notices => (unreadable::TITLE, unreadable::TEXT, retry_label(reading)),
    };
    rsx! {
        GateCard { width: GateWidth::Broad,
            GateAlert { text: words.plain(title) }
            GateText { text: words.plain(text) }
            Footer {
                start: rsx! {
                    ActionButton {
                        form: Control::UnlockLock.form(),
                        kind: ButtonKind::Neutral,
                        label: words.plain(side::USER_MENU_LOCK),
                        busy: reading,
                    }
                },
                end: rsx! {
                    ActionButton {
                        form: Control::UnlockRetry.form(),
                        kind: ButtonKind::Primary,
                        label: retry,
                        busy: reading,
                        autofocus: true,
                    }
                },
            }
        }
        Act { control: Control::UnlockRetry }
        Act { control: Control::UnlockLock }
    }
}
