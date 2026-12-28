// SPDX-License-Identifier: AGPL-3.0-only
//! The view of a node that was reached and is not used yet. The first run and
//! the Nodes page of the settings draw the same one; the buttons and the
//! notices around it are of each page.

use dioxus::prelude::*;

use super::node_copy::NodeIdBox;
use crate::components::chip::{Chip, ChipKind};
use crate::components::facts::{Fact, Facts};
use crate::components::icon::IconName;
use crate::components::node_id::id_ends;
use crate::components::note::{Note, NoteKind};
use crate::components::texts::texts;
use crate::model::node_copy::{NodeBox, NodeCopy};
use crate::port::first_run::ReachedNode;
use crate::text::first_run::node as key;
use crate::text::{Key, NoArgs, UserText};

/// What `node` is: that it was reached, its name and port, its id, and
/// `meaning`, the sentence that says what the id proves.
///
/// With `compare` the id is drawn whole, to be compared with the one the owner
/// gave, with a Copy button that submits `form`; `children` is that empty form.
/// Else only the end of the id labels the node. `line` is the class of the
/// sentences on the page.
#[component]
pub(crate) fn ReachedFacts(
    node: ReachedNode,
    compare: bool,
    meaning: Key<NoArgs>,
    line: &'static str,
    form: &'static str,
    copy: Option<NodeCopy>,
    children: Element,
) -> Element {
    let words = texts();
    let rows = vec![Fact::node(
        words.plain(key::FACT_NAME),
        UserText::new(node.name_and_port().to_owned()),
    )];
    rsx! {
        Chip {
            kind: ChipKind::Ok,
            label: words.plain(key::REACHED_CHIP),
            icon: Some(IconName::Check),
        }
        Facts { rows }
        if compare {
            NodeIdBox {
                id: node.id().clone(),
                place: NodeBox::Reached,
                form,
                copy,
            }
            {children}
        } else {
            Facts { rows: vec![id_ends(&node.id().label())] }
        }
        p { class: line, "{words.plain(meaning)}" }
        if compare {
            p { class: line, "{words.plain(key::FIRST_TIME)}" }
        }
    }
}

/// What a node can see of the person who uses it. The text of a node that was
/// looked up by its name says that the lookup is seen too.
#[component]
pub(crate) fn SeenByNode(node: ReachedNode) -> Element {
    let words = texts();
    let text = if node.looked_up_by_name() {
        key::SEE_TEXT
    } else {
        key::SEE_TEXT_ADDRESS
    };
    rsx! {
        Note {
            kind: NoteKind::Info,
            title: words.plain(key::SEE_TITLE),
            text: words.plain(text),
        }
    }
}
