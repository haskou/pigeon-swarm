// SPDX-License-Identifier: AGPL-3.0-only
//! The end mark: an empty element after the last message of a conversation.
//!
//! It is the one element of the client that hears `visible`. The runtime sends
//! that event once when the element is new, then each time it comes into the
//! window or leaves it. The event carries boxes and a time, no text, no field
//! and no name, and only one yes or no is read from it. It says that the end of
//! the chat was laid out in the window, not that a person looked.

use dioxus::prelude::*;

/// The mark. `onseen` gets whether it is in view; an event that does not say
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
