// SPDX-License-Identifier: AGPL-3.0-only
//! The unlock when the key store that answers is not the one the account was
//! set up with (design UL-22, UL-22b, UL-22c).
//!
//! "Retry" is the suggested action, and "Restore from seed" is the second one.
//! Only the confirm of the question "Is the old key store gone?" turns the two
//! round, and "Retry" stays. Nothing here says that a key is lost, and nothing
//! here removes anything.

use dioxus::prelude::*;

use super::handlers::Control;
use super::unlock::RESTORE_MARKER;
use super::{Act, Flow, Unbuilt};
use crate::components::action::ActionButton;
use crate::components::button::ButtonKind;
use crate::components::dialog::{Backdrop, Dialog, Opener};
use crate::components::gate::{Align, GateText};
use crate::components::texts::texts;
use crate::model::first_run::strings;
use crate::text::first_run::unlock as key;

/// The controls under the notice. `old_store_gone` is what the person
/// confirmed.
pub(super) fn controls(old_store_gone: bool) -> Element {
    let words = texts();
    if old_store_gone {
        return rsx! {
            // The button that opened the question is gone with it, so the
            // sentence that says what changed takes the focus: it is read
            // aloud, and the keys Enter and Space do nothing there.
            p {
                class: "gate-text centered old-store-gone",
                tabindex: "-1",
                autofocus: true,
                "{words.plain(key::ANOTHER_STORE_GONE_LINE)}"
            }
            div { class: "choices",
                Restore { kind: ButtonKind::Primary }
                Retry { kind: ButtonKind::Neutral }
            }
        };
    }
    rsx! {
        GateText { text: words.plain(key::ANOTHER_STORE_RETRY_LINE), align: Align::Centre }
        div { class: "choices",
            Retry { kind: ButtonKind::Primary }
            Restore { kind: ButtonKind::Neutral }
            Opener {
                form: Control::UnlockOldStoreGone.form(),
                kind: ButtonKind::Ghost,
                label: words.plain(key::ANOTHER_STORE_GONE_ACTION),
                wide: true,
            }
        }
    }
}

/// "Retry": back to the password form.
#[component]
fn Retry(kind: ButtonKind) -> Element {
    rsx! {
        ActionButton {
            form: Control::UnlockRetry.form(),
            kind,
            label: texts().plain(key::RETRY),
            wide: true,
        }
    }
}

/// "Restore from seed" and its marker.
#[component]
fn Restore(kind: ButtonKind) -> Element {
    rsx! {
        // Not built yet: restore the account from its recovery seed.
        div { class: "marked-choice",
            ActionButton {
                form: Control::UnlockRestore.form(),
                kind,
                label: texts().plain(key::RESTORE),
                wide: true,
                marker: Some(RESTORE_MARKER),
            }
            Unbuilt { part: strings::RESTORE_FROM_SEED, anchor: RESTORE_MARKER }
        }
    }
}

/// The question "Is the old key store gone?". The safe answer is "Cancel": it
/// has the focus, and the close button, the backdrop and the Escape key give
/// it too.
#[component]
pub(super) fn OldStoreGoneDialog() -> Element {
    let flow = use_context::<Flow>();
    let words = texts();
    rsx! {
        Dialog {
            title: words.plain(key::ANOTHER_STORE_GONE_TITLE),
            backdrop: Backdrop::SeeThrough,
            dismiss: Control::UnlockOldStoreCancel.form(),
            on_escape: move |()| flow.press(Control::UnlockOldStoreCancel),
            actions: rsx! {
                ActionButton {
                    form: Control::UnlockOldStoreConfirm.form(),
                    kind: ButtonKind::Neutral,
                    label: words.plain(key::ANOTHER_STORE_GONE_CONFIRM),
                }
                ActionButton {
                    form: Control::UnlockOldStoreCancel.form(),
                    kind: ButtonKind::Primary,
                    label: words.plain(key::ANOTHER_STORE_GONE_CANCEL),
                    autofocus: true,
                }
            },
            p { "{words.plain(key::ANOTHER_STORE_GONE_TEXT)}" }
        }
        Act { control: Control::UnlockOldStoreCancel }
        Act { control: Control::UnlockOldStoreConfirm }
    }
}
