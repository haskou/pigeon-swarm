// SPDX-License-Identifier: AGPL-3.0-only
//! The question "Stop setting up your account?".
//!
//! Its backdrop is opaque: nothing of the screen under it can be read or
//! captured while the question is open. The safe answer is "Keep going": it
//! has the focus, and the close button and the backdrop give it too. Nothing
//! is answered by a timer.
//!
//! Not built yet: Esc does not open or close this question. It needs a key
//! listener, and a page with a secret field has none.

use dioxus::prelude::*;

use super::Act;
use super::handlers::Control;
use crate::components::action::ActionButton;
use crate::components::button::ButtonKind;
use crate::components::dialog::{Backdrop, Dialog};
use crate::components::texts::texts;
use crate::text::first_run::seed as key;

/// The question, with the control that keeps the setup going and the control
/// that stops it. Each seed screen has its own two.
#[component]
pub(crate) fn CancelDialog(keep: Control, stop: Control) -> Element {
    let words = texts();
    rsx! {
        Dialog {
            title: words.plain(key::STOP_TITLE),
            backdrop: Backdrop::Opaque,
            dismiss: keep.form(),
            actions: rsx! {
                ActionButton { form: stop.form(), kind: ButtonKind::Neutral, label: words.plain(key::STOP_SETUP) }
                ActionButton {
                    form: keep.form(),
                    kind: ButtonKind::Primary,
                    label: words.plain(key::KEEP_GOING),
                    autofocus: true,
                }
            },
            p { "{words.plain(key::STOP_BODY)}" }
        }
        Act { control: keep }
        Act { control: stop }
    }
}
