// SPDX-License-Identifier: AGPL-3.0-only
//! An action without fields: a form of its own and the button that submits it.
//!
//! Why a form and not a click handler: once any element of the page listens for
//! `click`, the page script sends the values of the enclosing form with every
//! click, also a click inside a password field. A `submit` of an empty form
//! carries nothing. So Back, Cancel setup and every other action that takes no
//! field is an [`ActionForm`] with no field in it, and its [`ActionButton`] may
//! sit anywhere on the screen, also inside the form of the secret fields: the
//! `form` attribute ties the button to the empty form, so pressing it sends no
//! field value.

use dioxus::prelude::*;

use super::button::{Button, ButtonKind};
use super::icon::IconName;
use crate::text::Message;

/// The form of one action. It has no box of its own in the layout.
///
/// The submit is always stopped here, before the handler runs: the page never
/// navigates. `children` may hold the button; a button elsewhere names the form
/// by `id`.
#[component]
pub fn ActionForm(
    id: &'static str,
    onsubmit: EventHandler<FormEvent>,
    children: Element,
) -> Element {
    rsx! {
        form {
            id,
            class: "action-form",
            onsubmit: move |event: FormEvent| {
                event.prevent_default();
                onsubmit.call(event);
            },
            {children}
        }
    }
}

/// The button of an [`ActionForm`], tied to it by the id of the form. The props
/// are those of [`Button`].
#[component]
pub fn ActionButton(
    form: &'static str,
    kind: ButtonKind,
    label: Message,
    #[props(default)] busy: bool,
    #[props(default)] wide: bool,
    #[props(default)] autofocus: bool,
    #[props(default)] marker: Option<&'static str>,
    #[props(default)] icon: Option<IconName>,
    #[props(default)] small: bool,
    #[props(default)] spoken: Option<Message>,
) -> Element {
    rsx! {
        Button { kind, label, form, busy, wide, autofocus, marker, icon, small, spoken }
    }
}
