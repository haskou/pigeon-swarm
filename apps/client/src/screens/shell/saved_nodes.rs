// SPDX-License-Identifier: AGPL-3.0-only
//! The other saved nodes on the Nodes page, and the question before one of them
//! is removed.
//!
//! - A row has "Remove" only while the node of the account is known. Otherwise
//!   one sentence says why no row has it.
//! - Nothing is removed before "Remove" in the question. "Keep the node" comes
//!   first and has the focus; Escape, the cross and the backdrop take it too.
//! - The words say only that the check at the next starts ends. The owner of the
//!   node may have seen earlier starts, the node keeps what it has, and a contact
//!   may still send messages there.
//! - The names come from the settings file, which is plain text: they are drawn
//!   as text. The end of the id is a label, and nobody compares it here.

use dioxus::prelude::*;

use super::handlers::{QuestionPress, ShellControl};
use super::parts::LockWhile;
use super::{Desk, Fixed};
use crate::components::action::ActionButton;
use crate::components::button::{Button, ButtonKind};
use crate::components::dialog::{Backdrop, Dialog, Opener};
use crate::components::texts::texts;
use crate::components::untrusted::{Sentence, Untrusted};
use crate::model::shell::{NodePlace, NodesNews, NodesPage, RemovalPress, RemoveNode};
use crate::port::first_run::SavedNode;
use crate::screens::first_run::node::ID_LABEL_CHARACTERS;
use crate::text::arguments::Ended;
use crate::text::shell::nodes as key;
use crate::text::signin_nodes::panel;
use crate::text::{Named, UserText};

/// The id of the box of the question that names the node: the dialog is
/// described by it.
const NODE_ID: &str = "remove-node-box";

/// The control of `press`.
const fn control_of(press: RemovalPress) -> ShellControl {
    ShellControl::NodeQuestion(QuestionPress::Removal(press))
}

/// The card of the other saved nodes of `page`; nothing when there is none.
#[component]
pub(super) fn OtherNodes(page: NodesPage) -> Element {
    let words = texts();
    let can_remove = page.can_remove();
    // After a removal the title of the page has the focus, and no button asks
    // for it.
    let takes_focus = !matches!(page.news, NodesNews::Removed(_));
    let rows: Vec<(NodePlace, SavedNode)> = page
        .others()
        .map(|(place, node)| (place, node.clone()))
        .collect();
    if rows.is_empty() {
        return rsx! {};
    }
    let about = if can_remove {
        key::LISTED_TEXT
    } else {
        key::LISTED_LOCKED
    };
    rsx! {
        section { class: "settings-card",
            h2 { class: "settings-card-title", "{words.plain(key::LISTED_TITLE)}" }
            p { class: "settings-card-text", "{words.plain(about)}" }
            ul { class: "device-list",
                for (place, node) in rows {
                    NodeRow { place, node, can_remove, takes_focus }
                }
            }
        }
    }
}

/// One saved node, with "Remove" when it can go. The spoken name of the button
/// has the name of the node: every row shows the same word.
#[component]
fn NodeRow(place: NodePlace, node: SavedNode, can_remove: bool, takes_focus: bool) -> Element {
    let words = texts();
    let control = control_of(RemovalPress::Ask(place));
    let form = control.form().unwrap_or_default();
    let name = UserText::new(node.name_and_port().to_owned());
    let label = words.plain(key::REMOVE);
    let spoken = words.attribute(key::REMOVE_NAMED, &Named, &[name]);
    rsx! {
        li { class: "device-row",
            div { class: "device-head",
                NodeWords { node }
                if can_remove && takes_focus {
                    Opener { form, kind: ButtonKind::Neutral, label, small: true, spoken }
                } else if can_remove {
                    Button { form, kind: ButtonKind::Neutral, label, small: true, spoken }
                }
            }
            if can_remove {
                Fixed { control }
            }
        }
    }
}

/// The name and port of a saved node, over the end of its id.
#[component]
fn NodeWords(node: SavedNode) -> Element {
    let words = texts();
    let end = UserText::new(node.id().ending(ID_LABEL_CHARACTERS));
    rsx! {
        div { class: "signin-node-words",
            p { class: "signin-node-name",
                Untrusted { text: UserText::new(node.name_and_port().to_owned()) }
            }
            p { class: "device-note",
                Sentence { parts: words.sentence(panel::SAVED_ID, &Ended, &[end]) }
            }
        }
    }
}

/// "Remove this node?", about the node of the row that was pressed.
#[component]
pub(super) fn RemoveDialog(question: RemoveNode) -> Element {
    let desk = use_context::<Desk>();
    let words = texts();
    let keep = control_of(RemovalPress::Keep).form().unwrap_or_default();
    let busy = question.removing.is_some();
    rsx! {
        Dialog {
            title: words.plain(key::REMOVE_TITLE),
            backdrop: Backdrop::SeeThrough,
            dismiss: keep,
            on_escape: move |()| desk.press(control_of(RemovalPress::Keep)),
            step: u8::from(busy),
            about: NODE_ID,
            foot_start: true,
            actions: rsx! {
                LockWhile { waiting: busy }
                ActionButton {
                    form: keep,
                    kind: ButtonKind::Primary,
                    label: words.plain(key::REMOVE_KEEP),
                    autofocus: true,
                }
                ActionButton {
                    form: control_of(RemovalPress::Confirm).form().unwrap_or_default(),
                    kind: ButtonKind::Danger,
                    label: words.plain(key::REMOVE),
                    busy,
                }
            },
            div { class: "device-row", id: NODE_ID,
                NodeWords { node: question.node }
            }
            p { "{words.plain(key::REMOVE_TEXT)}" }
            p { "{words.plain(key::REMOVE_SEEN)}" }
            p { class: "erase-note", "{words.plain(key::REMOVE_AGAIN)}" }
        }
        Fixed { control: control_of(RemovalPress::Keep) }
        Fixed { control: control_of(RemovalPress::Confirm) }
    }
}
