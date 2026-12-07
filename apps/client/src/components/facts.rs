// SPDX-License-Identifier: AGPL-3.0-only
//! The facts list: rows of a name and its value, with a line between rows.

use dioxus::prelude::*;

/// One row: what the fact is called and what it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fact {
    /// The name of the fact, a fixed text of the client.
    pub key: String,
    /// The value. It may be text the user typed; it is drawn as text.
    pub value: String,
}

impl Fact {
    /// A row from its two texts.
    #[must_use]
    pub fn new(key: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            key: key.into(),
            value: value.into(),
        }
    }
}

/// The list, in the order given.
#[component]
pub fn Facts(rows: Vec<Fact>) -> Element {
    rsx! {
        dl { class: "facts",
            for row in rows {
                div { class: "fact",
                    dt { class: "fact-key", "{row.key}" }
                    dd { class: "fact-value", "{row.value}" }
                }
            }
        }
    }
}
