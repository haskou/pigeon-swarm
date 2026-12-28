// SPDX-License-Identifier: AGPL-3.0-only
//! The two marks of a conversation: empty elements that say one yes or no.
//!
//! They are the only elements of the client that hear `visible`. The runtime
//! sends that event once when the element is new, then each time it comes into
//! the window or leaves it. The event carries boxes and a time, no text, no
//! field and no name, and only one yes or no is read from it.
//!
//! - The end mark stands after the last message. It says that the end of the
//!   chat was laid out in the window, not that a person looked.
//! - The empty mark stands after the message field. The style sheet draws it
//!   only while the field is empty, so it speaks when that changes and not at
//!   each key, and it never holds what is typed.

use dioxus::prelude::*;

/// The end mark. `onseen` gets whether it is in view; an event that does not say
/// so counts as no.
#[component]
pub fn EndMark(onseen: Callback<bool>) -> Element {
    rsx! {
        div {
            class: "end-mark",
            "aria-hidden": "true",
            onvisible: move |event: VisibleEvent| {
                onseen.call(event.is_intersecting().unwrap_or(false));
            },
        }
    }
}

/// The empty mark, with the element id `id`: a sibling after the message field.
/// `onempty` gets whether the field is empty; an event that does not say so
/// counts as no, so a text nobody knows of is not wiped.
#[component]
pub fn EmptyMark(id: String, onempty: Callback<bool>) -> Element {
    rsx! {
        div {
            id: "{id}",
            class: "empty-mark",
            "aria-hidden": "true",
            onvisible: move |event: VisibleEvent| {
                onempty.call(event.is_intersecting().unwrap_or(false));
            },
        }
    }
}
