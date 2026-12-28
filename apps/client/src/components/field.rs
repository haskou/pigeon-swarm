// SPDX-License-Identifier: AGPL-3.0-only
//! The text field for text that is no secret: a label, the input, a help line.
//!
//! The states "empty", "filled" and "focus" of the design are states of the
//! webview (placeholder shown, text typed, focus) and are drawn by the style
//! sheet. The error and the disabled state arrive as [`FieldState`].
//!
//! A field can take several lines (`lines`): the bio of a profile may hold
//! line breaks, which a one-line input would strip from the text it starts
//! with.
//!
//! A password, a seed group or any other secret never goes through this
//! component: it has its own, [`SecretField`](super::secret_field::SecretField).

use dioxus::prelude::*;

use crate::text::{Message, UserText};

/// The state of a field that the screen decides.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FieldState {
    /// The field takes text.
    #[default]
    Ready,
    /// The last submit refused the text: a danger edge, and the help line says why.
    Error,
    /// The field takes no text while the stage is at work.
    Disabled,
}

impl FieldState {
    /// The classes of the field for this state.
    #[must_use]
    pub const fn class(self) -> &'static str {
        match self {
            Self::Ready => "field",
            Self::Error => "field error",
            Self::Disabled => "field disabled",
        }
    }

    /// `true` when the input takes no text.
    #[must_use]
    pub const fn is_disabled(self) -> bool {
        matches!(self, Self::Disabled)
    }

    /// `true` when the last submit left the field refused.
    #[must_use]
    pub const fn is_error(self) -> bool {
        matches!(self, Self::Error)
    }
}

/// A text field.
///
/// - `name`: the name of the value in the submit of the form; also the base of
///   the ids that tie the label and the help line to the input.
/// - `value`: text the field starts with (what the user typed before a refused
///   submit). It is set as the default value of the input, never as markup.
/// - `required`: the webview holds the submit back while the field is empty.
/// - `lines`: the number of lines the field shows; with more than one it is a
///   multi-line control that keeps line breaks in its start value and in what
///   it sends.
/// - `autofocus`: the page script gives the input the focus when it appears (a
///   dialog whose one question is this field).
#[component]
pub fn Field(
    name: &'static str,
    label: Message,
    #[props(default)] placeholder: Option<Message>,
    #[props(default)] help: Option<Message>,
    #[props(default)] value: Option<UserText>,
    #[props(default)] state: FieldState,
    #[props(default)] required: bool,
    #[props(default)] autofocus: bool,
    #[props(default)] lines: Option<u8>,
) -> Element {
    let help_id = format!("help-{name}");
    let described_by = help.as_ref().map(|_| help_id.clone());
    rsx! {
        div { class: state.class(),
            label { class: "field-label", r#for: "field-{name}", "{label}" }
            if let Some(rows) = lines.filter(|rows| *rows > 1) {
                div { class: "field-box multi",
                    textarea {
                        id: "field-{name}",
                        class: "field-input multi field-text",
                        name,
                        placeholder,
                        rows: rows.to_string(),
                        required,
                        autofocus,
                        disabled: state.is_disabled(),
                        "aria-describedby": described_by,
                        "{value.as_ref().map_or(\"\", UserText::as_str)}"
                    }
                }
            } else {
                div { class: "field-box",
                    input {
                        id: "field-{name}",
                        class: "field-input",
                        r#type: "text",
                        name,
                        placeholder,
                        initial_value: value.as_ref().map(UserText::as_str),
                        required,
                        autofocus,
                        disabled: state.is_disabled(),
                        "aria-describedby": described_by,
                    }
                }
            }
            if let Some(help) = help {
                p { class: "field-help", id: "{help_id}", "{help}" }
            }
        }
    }
}
