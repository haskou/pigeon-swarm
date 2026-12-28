// SPDX-License-Identifier: AGPL-3.0-only
//! The question about a node that does not have the account, and the text while
//! a node is asked for it. The Nodes page and the node step after an unlock draw
//! the same ones.
//!
//! "Cancel" has the focus and is what Escape, the cross and the backdrop mean.
//! The other button is off until the box is ticked. The name and port of the
//! node stand in the box at the top, never in the title or on a button.

use dioxus::prelude::*;

use crate::components::action::ActionButton;
use crate::components::button::{Button, ButtonKind};
use crate::components::checkbox::Checkbox;
use crate::components::dialog::{Backdrop, Dialog};
use crate::components::facts::{Fact, Facts};
use crate::components::texts::texts;
use crate::model::account_at::{Without, first_sentence};
use crate::text::UserText;
use crate::text::first_run::node as first;
use crate::text::node_account::account as key;
use crate::text::shell::nodes::CANCEL;

/// The id of the box that says what using the node means: the dialog is
/// described by it.
pub(crate) const ABOUT_ID: &str = "node-account-about";

/// The id of the text while a node is asked.
pub(crate) const ASKING_ID: &str = "node-asking";

/// The question about the node at `name`, its name and port, asked for `why`.
///
/// - `cancel`: the id of the form of "Cancel", and `on_cancel` what Escape does.
/// - `form` and `field`: the form of "Use this node anyway" and the name of its
///   box, and `on_use` its submit.
#[component]
pub(crate) fn AccountQuestion(
    name: UserText,
    why: Without,
    cancel: &'static str,
    on_cancel: Callback<()>,
    form: &'static str,
    field: &'static str,
    on_use: Callback<FormEvent>,
) -> Element {
    let words = texts();
    rsx! {
        Dialog {
            title: words.plain(key::QUESTION_TITLE),
            backdrop: Backdrop::SeeThrough,
            dismiss: cancel,
            on_escape: on_cancel,
            about: ABOUT_ID,
            scrolls: true,
            actions: rsx! {
                ActionButton {
                    form: cancel,
                    kind: ButtonKind::Neutral,
                    label: words.plain(CANCEL),
                    autofocus: true,
                }
                Button { kind: ButtonKind::Danger, label: words.plain(key::QUESTION_USE), form }
            },
            Facts { rows: vec![Fact::node(words.plain(first::FACT_NAME), name)] }
            div { id: ABOUT_ID, class: "node-account-about",
                p { class: "node-account-why", "{words.plain(first_sentence(why))}" }
                p { "{words.plain(key::QUESTION_TEXT)}" }
                p { "{words.plain(key::QUESTION_MORE)}" }
            }
            form {
                id: form,
                class: "stack gated",
                onsubmit: move |event: FormEvent| on_use.call(event),
                Checkbox { name: field, label: words.plain(key::QUESTION_BOX), required: true }
            }
        }
    }
}

/// What is asked of a node, drawn while it is asked. It is heard without a status
/// region, because a page with the box of a whole node ID has no second one: the
/// button that was pressed goes off, so the text takes the focus
/// (`takes_focus`); in a dialog it describes the button that has it
/// ([`ASKING_ID`]).
#[component]
pub(crate) fn AskingText(takes_focus: bool) -> Element {
    let words = texts();
    rsx! {
        p {
            id: ASKING_ID,
            class: "node-asking",
            tabindex: "-1",
            autofocus: takes_focus,
            "{words.plain(key::ASKING)}"
        }
    }
}
