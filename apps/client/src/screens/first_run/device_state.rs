// SPDX-License-Identifier: AGPL-3.0-only
//! The unlock when the state of this device cannot be read: the account does
//! not open. The state is read again, or the account is locked.

use dioxus::prelude::*;

use super::Act;
use super::handlers::Control;
use crate::components::action::ActionButton;
use crate::components::button::ButtonKind;
use crate::components::gate::{Footer, GateAlert, GateCard, GateText, GateWidth};
use crate::components::texts::texts;
use crate::text::common::words as common;
use crate::text::removed::state as key;
use crate::text::shell::side;

/// The card. While the state is read again (`reading`) both buttons are off and
/// keep their words.
#[component]
pub fn StateNotRead(reading: bool) -> Element {
    let words = texts();
    rsx! {
        GateCard { width: GateWidth::Broad,
            GateAlert { text: words.plain(key::TITLE) }
            GateText { text: words.plain(key::TEXT) }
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
                        label: words.plain(common::TRY_AGAIN),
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
