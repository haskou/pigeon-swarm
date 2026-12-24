// SPDX-License-Identifier: AGPL-3.0-only
//! The panel under the unlock card: the nodes the settings file names, each
//! with how it answered.
//!
//! The list is made by [`use_node_list`] in the root of the window. The panel
//! only draws it. The first panel of a run has the nodes checked; the checks
//! are tasks of the root, so a screen that takes the panel away ends none of
//! them. The list ends once a password was accepted, a node was saved or an
//! account is being made ([`FirstRun::ends_the_saved_nodes`]): no later unlock
//! screen has the panel.
//!
//! [`FirstRun::ends_the_saved_nodes`]: crate::model::first_run::FirstRun::ends_the_saved_nodes
//!
//! The panel holds no control: nothing here checks a node again, chooses one
//! or accepts an id. Names and ids come from a file and are drawn as text.

use std::rc::Rc;

use dioxus::prelude::*;

use super::node::ID_LABEL_CHARACTERS;
use crate::components::chip::{Chip, ChipKind};
use crate::components::icon::{Icon, IconName, IconSize};
use crate::components::note::{Note, NoteKind};
use crate::components::texts::texts;
use crate::components::untrusted::{Sentence, Untrusted};
use crate::model::first_run::node_list::{Check, ListNote, NodeList, NodeRow};
use crate::model::first_run::unlock::UnlockState;
use crate::port::saved_nodes::{NodeAnswer, SavedNodes};
use crate::text::arguments::Ended;
use crate::text::signin_nodes::panel as key;
use crate::text::{Key, NoArgs, UserText};

/// The id of the title, which names the region.
const TITLE_ID: &str = "signin-nodes-title";

/// The saved nodes, as the value of the root context.
#[derive(Clone)]
pub struct SavedNodesHandle(pub Rc<dyn SavedNodes>);

/// The list of the window and the call that has it checked.
#[derive(Clone, Copy)]
struct Nodes {
    list: Signal<NodeList>,
    check: Callback<()>,
}

/// Makes the list of the saved nodes for the window and gives it to the panels
/// under the calling scope: the root, so the list and its checks outlive every
/// draw of the unlock screen. The list ends for good once `ended` says so.
/// A window with no [`SavedNodesHandle`] has an empty list.
pub fn use_node_list(ended: bool) {
    let saved = use_hook(try_consume_context::<SavedNodesHandle>);
    let mut list = use_signal(|| {
        NodeList::of(
            saved
                .as_ref()
                .map(|handle| handle.0.nodes())
                .unwrap_or_default(),
        )
    });
    // A draw writes no signal: a task ends the list after it.
    if ended && !list.peek().rows().is_empty() {
        spawn(async move { list.write().end() });
    }
    // The call comes from the draw of a panel: a task writes the list after it.
    let check = use_callback(move |()| {
        let saved = saved.clone();
        spawn(async move {
            let Some(SavedNodesHandle(saved)) = saved else {
                return;
            };
            let places = list.write().begin();
            for place in places {
                let answer = saved.check(place);
                spawn(async move {
                    let answer = answer.await;
                    list.write().answered(place, answer);
                });
            }
        });
    });
    use_context_provider(|| Nodes { list, check });
}

/// Whether the unlock screen has the panel in `state`: while the password can
/// still open the account. Where it cannot, the panel would only draw the eye
/// from what the card says, and its note that the person can unlock is wrong.
/// With another key store than the one of the set-up it cannot, and nothing but
/// the card lies behind the question about the old one; "Retry" leads to the
/// form, which has the panel.
#[must_use]
pub const fn shown_beside(state: UnlockState) -> bool {
    match state {
        UnlockState::Form { .. }
        | UnlockState::FormAfterSend
        | UnlockState::FormTryAnyway { .. }
        | UnlockState::MemoryShort { .. }
        | UnlockState::AllocFailed
        | UnlockState::KeyStoreTemporary
        | UnlockState::OpenElsewhere
        | UnlockState::Unclassified
        | UnlockState::Unlocking
        | UnlockState::UnlockingAnyway
        | UnlockState::Improving
        | UnlockState::ImprovingAnyway => true,
        UnlockState::AnotherKeyStore { .. }
        | UnlockState::AskingOldStoreGone
        | UnlockState::KeyStoreAdapterFault
        | UnlockState::KeyOfAnotherBuild
        | UnlockState::KeyLost
        | UnlockState::Damaged
        | UnlockState::TargetRefused
        | UnlockState::Opening
        | UnlockState::HandOverFailed
        | UnlockState::Opened
        | UnlockState::NotRead(_)
        | UnlockState::ReadingAgain(_)
        | UnlockState::OpeningToRead
        | UnlockState::OpenedToRead => false,
    }
}

/// The panel; nothing when the settings name no node.
#[component]
pub fn NodeListPanel() -> Element {
    let Some(nodes) = use_hook(try_consume_context::<Nodes>) else {
        return rsx! {};
    };
    use_hook(|| nodes.check.call(()));
    let words = texts();
    let list = nodes.list.read();
    if list.rows().is_empty() {
        return rsx! {};
    }
    let head = if list.checking() {
        key::CHECKING
    } else {
        key::CHECKED
    };
    rsx! {
        section { class: "signin-nodes", "aria-labelledby": TITLE_ID,
            div {
                h2 { id: TITLE_ID, class: "settings-card-title", "{words.plain(key::TITLE)}" }
                p { class: "meter-note", "{words.plain(head)}" }
            }
            ul { class: "signin-node-rows",
                for row in list.rows().iter().cloned() {
                    NodeItem { row }
                }
            }
            {list.note().map(note)}
        }
    }
}

/// One node: its name and port, then the end of its saved id and the chip. It
/// does not say which node the account uses: nobody knows that before the
/// unlock.
#[component]
fn NodeItem(row: NodeRow) -> Element {
    let words = texts();
    let (kind, icon, label) = chip(row.check);
    let end = UserText::new(row.node.id().ending(ID_LABEL_CHARACTERS));
    rsx! {
        li { class: "signin-node",
            span { class: "signin-node-mark",
                Icon { name: IconName::Server, size: IconSize::Px17 }
            }
            div { class: "signin-node-words",
                p { class: "signin-node-name",
                    Untrusted { text: UserText::new(row.node.name_and_port().to_owned()) }
                }
                div { class: "signin-node-line",
                    p { class: "device-note",
                        Sentence { parts: words.sentence(key::SAVED_ID, &Ended, &[end]) }
                    }
                    Chip { kind, label: words.plain(label), icon }
                }
            }
        }
    }
}

/// The chip of a check, the one place that says how a node answered. The one
/// of a node that answers has no check mark: a match is no proof of who wrote
/// the id in the file.
const fn chip(check: Check) -> (ChipKind, Option<IconName>, Key<NoArgs>) {
    match check {
        Check::Checking => (ChipKind::Line, Some(IconName::Clock), key::CHIP_CHECKING),
        Check::Answered(NodeAnswer::Up) => (ChipKind::Ok, None, key::CHIP_UP),
        Check::Answered(NodeAnswer::Down) => {
            (ChipKind::Line, Some(IconName::Close), key::CHIP_DOWN)
        }
        Check::Answered(NodeAnswer::WrongId) => {
            (ChipKind::Warn, Some(IconName::Alert), key::CHIP_WRONG)
        }
    }
}

/// The note under the rows.
fn note(note: ListNote) -> Element {
    let words = texts();
    let (kind, text) = match note {
        ListNote::AnotherId => (NoteKind::Warn, key::WRONG_NOTE),
        ListNote::AllDown => (NoteKind::Info, key::DOWN_NOTE),
    };
    rsx! {
        Note { kind, text: words.plain(text) }
    }
}

#[cfg(test)]
mod tests;
