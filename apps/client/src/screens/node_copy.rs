// SPDX-License-Identifier: AGPL-3.0-only
//! The box of a whole node ID with its Copy button, and the pasteboard the
//! button writes to. The first run and the Nodes page of the settings draw the
//! same box.
//!
//! The button is the submit of an empty form, as every control without a field,
//! so its press carries nothing: the root that hears it knows the ID.

use std::rc::Rc;

use dioxus::prelude::*;

use crate::components::action::ActionButton;
use crate::components::button::ButtonKind;
use crate::components::code_box::{CodeBox, Help};
use crate::components::spoken::spoken;
use crate::components::texts::texts;
use crate::model::node_copy::{NodeBox, NodeCopy};
use crate::port::first_run::NodeId;
use crate::port::public_copy::{NoPasteboard, PublicPasteboard};
use crate::text::UserText;
use crate::text::copied::CopyAnswer;
use crate::text::first_run::node as key;
use crate::text::spoken::SpokenWords;

/// The system pasteboard for public values, as a value of the root context.
#[derive(Clone)]
pub struct PasteboardHandle(pub Rc<dyn PublicPasteboard>);

/// The pasteboard of the window. A window without one, such as a screen drawn
/// on its own, copies nothing and says so.
pub(crate) fn pasteboard() -> Rc<dyn PublicPasteboard> {
    try_use_context::<PasteboardHandle>().map_or_else(
        || Rc::new(NoPasteboard) as Rc<dyn PublicPasteboard>,
        |handle| handle.0,
    )
}

/// The whole ID of a node, in groups of four, in the code face, with its Copy
/// button. A click selects all of it.
///
/// `form` is the empty form the button submits; the caller draws it. `copy` is
/// the last press of a Copy button: its answer is drawn here only when it is
/// the press of this box and this ID.
#[component]
pub(crate) fn NodeIdBox(
    id: NodeId,
    place: NodeBox,
    form: &'static str,
    copy: Option<NodeCopy>,
) -> Element {
    let words = texts();
    let spoken_words = SpokenWords::of(&words);
    let grouped = id.grouped();
    let answer = copy.map_or(CopyAnswer::Nothing, |copy| copy.line(place, &id));
    rsx! {
        CodeBox {
            label: words.plain(place.label()),
            value: UserText::new(grouped.clone()),
            spoken: UserText::new(spoken(&grouped, &spoken_words)),
            spoken_lang: spoken_words.language().tag(),
            help: Help::Answer(answer),
            whole: true,
            button: rsx! {
                ActionButton {
                    form,
                    kind: ButtonKind::Neutral,
                    label: words.plain(key::COPY),
                    spoken: words.plain(place.copy_name()),
                    small: true,
                }
            },
        }
    }
}

#[cfg(test)]
pub(crate) mod tests;
