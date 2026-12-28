// SPDX-License-Identifier: AGPL-3.0-only
//! How a test presses what a page draws, without a webview: which element has
//! which id and hears which event, as the page tells the window, and the real
//! events the window would send.
//!
//! `tests/two_profiles.rs` includes this file with `#[path]`, so it names
//! nothing of the client and holds no test.

use std::any::Any;
use std::collections::BTreeMap;
use std::rc::Rc;

use dioxus::core::{AttributeValue, ElementId, Mutation};
use dioxus::html::{
    PlatformEventData, SerializedFormData, SerializedFormObject, SerializedHtmlEventConverter,
    set_event_converter,
};
use dioxus::prelude::*;

/// What the changes of a page said about its elements so far.
#[derive(Default)]
pub(crate) struct Elements {
    /// Every listener the page asked for since it was opened, in order.
    listeners: Vec<(String, ElementId)>,
    /// The element that was last given each `id` the page set from a value.
    ids: BTreeMap<String, ElementId>,
}

impl Elements {
    /// Takes in the changes `edits`, which the window would apply.
    pub(crate) fn remember(&mut self, edits: &[Mutation]) {
        for edit in edits {
            match edit {
                Mutation::NewEventListener { name, id } => {
                    self.listeners.push((name.clone(), *id));
                }
                Mutation::SetAttribute {
                    name: "id",
                    value: AttributeValue::Text(text),
                    id,
                    ..
                } => {
                    self.ids.insert(text.clone(), *id);
                }
                _ => {}
            }
        }
    }

    /// Every listener the page asked for, in order.
    pub(crate) fn listeners(&self) -> &[(String, ElementId)] {
        &self.listeners
    }

    /// The element that has the id `id`. The id has to be one the page set
    /// from a value, as every form of the client does.
    pub(crate) fn with_id(&self, id: &str) -> ElementId {
        self.ids
            .get(id)
            .copied()
            .unwrap_or_else(|| panic!("the page never set the id {id} from a value"))
    }
}

/// Hands the element `id` of `dom` a real event of `kind` and does no more:
/// nothing is drawn and no task runs. Returns `true` when a handler stopped the
/// default action of the webview.
pub(crate) fn hand(dom: &VirtualDom, kind: &str, id: ElementId, data: impl Any) -> bool {
    set_event_converter(Box::new(SerializedHtmlEventConverter));
    let data: Rc<dyn Any> = Rc::new(PlatformEventData::new(Box::new(data)));
    let event = Event::new(data, true);
    dom.runtime().handle_event(kind, event.clone(), id);
    !event.default_action_enabled()
}

/// What a submit of a form with the named values `fields` carries.
pub(crate) fn form_data(fields: &[(&str, &str)]) -> SerializedFormData {
    let values = fields
        .iter()
        .map(|(key, text)| SerializedFormObject {
            key: (*key).to_owned(),
            text: Some((*text).to_owned()),
            file: None,
        })
        .collect();
    SerializedFormData::new(String::new(), values)
}
