// SPDX-License-Identifier: AGPL-3.0-only
//! The secret field: the one way a password, a seed group or a whole recovery
//! seed is typed.
//!
//! What the component guarantees:
//!
//! - The field is masked (`type=password`) until the user asks to see it. Show
//!   and Hide is a `details` element: its `toggle` event carries no data, so
//!   the typed text does not cross to the process when the user presses it. The
//!   screen flips a flag of its model and passes it back as `revealed`; the
//!   webview keeps the typed text when the type of the input changes.
//! - Before and after Show the field switches off spell checking, correction,
//!   capitalisation, suggestions and the fill of password managers.
//! - Copy and Cut are stopped on the field (their events carry no data either),
//!   and its text cannot be dragged.
//! - The component holds no value and has no `value` prop. The text is read by
//!   the submit handler of the form the field sits in. The screen then replaces
//!   the form, so the field comes back empty, or keeps it, and the webview
//!   keeps the typed text.
//!
//! The form of a secret field holds no other listener. A button of another
//! action on the same screen belongs to an empty form of its own
//! ([`ActionForm`](super::action::ActionForm)).

use dioxus::prelude::*;

use super::field::FieldState;
use super::texts::texts;
use crate::text::Message;
use crate::text::common::controls;

/// The shape the webview checks before it lets the form submit. The check runs
/// in the webview: no character crosses to the process for it.
///
/// No shape has a longest text for the webview to hold: a field with a
/// `maxlength` drops the characters after it in silence, and what is left can
/// have the right shape. The pattern refuses a text that is too long, whole.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretShape {
    /// A password: any text, not empty.
    Password,
    /// The answer to the seed check: the four letters or digits of a group,
    /// or these and its check letter.
    GroupAnswer,
    /// A whole recovery seed: any text, not empty. The account library reads
    /// it; a pattern here would be a second reader.
    WholeSeed,
}

impl SecretShape {
    /// The shortest text the webview lets through, if the shape has one.
    #[must_use]
    pub const fn shortest(self) -> Option<&'static str> {
        match self {
            Self::Password | Self::WholeSeed => None,
            Self::GroupAnswer => Some("4"),
        }
    }

    /// The pattern the webview asks for, if the shape has one.
    #[must_use]
    pub const fn pattern(self) -> Option<&'static str> {
        match self {
            Self::Password | Self::WholeSeed => None,
            Self::GroupAnswer => Some("[0-9A-Za-z]{4,5}"),
        }
    }
}

/// A secret field with its Show or Hide control.
///
/// - `name`: the name of the value in the submit of the form.
/// - `revealed`: the flag of the model; `false` draws the masked field.
/// - `reveal_name`: the fixed name of the Show or Hide control for assistive
///   technology, for example "Show password".
/// - `ontoggle`: called with no data when the user presses Show or Hide.
/// - `state`: [`FieldState::Disabled`] draws a field that takes no text and has
///   no Show control.
/// - `notes`: the id of an element of the screen that says more about the
///   field, read after the help.
/// - `autofocus`: the field takes the focus. Only for one that is new and empty,
///   or that kept what was typed in it: an engine selects a text put there by
///   the page.
/// - `shows`: the key of the Show or Hide control. A screen that masks the field
///   and keeps it gives a new one, because an open `details` stays open.
#[component]
pub fn SecretField(
    name: &'static str,
    label: Message,
    shape: SecretShape,
    revealed: bool,
    reveal_name: Message,
    ontoggle: EventHandler<()>,
    #[props(default)] placeholder: Option<Message>,
    #[props(default)] help: Option<Message>,
    #[props(default)] state: FieldState,
    #[props(default)] notes: Option<&'static str>,
    #[props(default)] autofocus: bool,
    #[props(default)] shows: Option<u64>,
) -> Element {
    let help_id = format!("help-{name}");
    let described_by = match (&help, notes) {
        (Some(_), Some(notes)) => Some(format!("{help_id} {notes}")),
        (Some(_), None) => Some(help_id.clone()),
        (None, notes) => notes.map(str::to_owned),
    };
    let field_type = if revealed { "text" } else { "password" };
    let words = texts();
    let reveal_word = words.plain(if revealed {
        controls::HIDE
    } else {
        controls::SHOW
    });
    rsx! {
        div { class: state.class(),
            label { class: "field-label", r#for: "field-{name}", "{label}" }
            div { class: "field-box",
                input {
                    id: "field-{name}",
                    class: "field-input secret",
                    r#type: field_type,
                    name,
                    placeholder,
                    required: true,
                    minlength: shape.shortest(),
                    pattern: shape.pattern(),
                    disabled: state.is_disabled(),
                    autofocus: autofocus,
                    autocomplete: "off",
                    "autocapitalize": "none",
                    autocorrect: "off",
                    spellcheck: "false",
                    "writingsuggestions": "false",
                    "data-1p-ignore": "true",
                    "data-lpignore": "true",
                    "data-bwignore": "true",
                    "data-form-type": "other",
                    "aria-describedby": described_by,
                    "aria-invalid": state.is_error().then_some("true"),
                    oncopy: move |event: ClipboardEvent| event.prevent_default(),
                    oncut: move |event: ClipboardEvent| event.prevent_default(),
                }
                if !state.is_disabled() {
                    // One keyed item: a new key gives a closed control, and the
                    // field beside it stays. Setting `open` would fire `toggle`.
                    for shows in std::iter::once(shows) {
                        details {
                            key: "{shows:?}",
                            class: "reveal",
                            ontoggle: move |_| ontoggle.call(()),
                            summary { class: "reveal-control", "aria-label": reveal_name.clone(),
                                "{reveal_word}"
                            }
                        }
                    }
                }
            }
            if let Some(help) = help {
                p { class: "field-help", id: "{help_id}", "{help}" }
            }
        }
    }
}
