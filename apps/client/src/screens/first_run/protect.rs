// SPDX-License-Identifier: AGPL-3.0-only
//! Protect this device: the password of the new profile, typed twice.
//!
//! The two fields are secret fields in one form. Nothing is heard while the
//! person types: the form is read once, when it is submitted, and then
//! replaced by a new one with empty fields, whatever came of the submit. The
//! other buttons of the screen belong to empty forms of their own, so pressing
//! them sends no field.

use dioxus::prelude::*;

use super::handlers::{Control, Toggle};
use super::{Act, Flow, NoticeBox, Unbuilt, forms};
use crate::components::action::ActionButton;
use crate::components::button::{Button, ButtonKind};
use crate::components::dialog::{Backdrop, Dialog};
use crate::components::field::FieldState;
use crate::components::gate::{Footer, GateCard, GateTitle, GateWidth, StepLine};
use crate::components::secret_field::{SecretField, SecretShape};
use crate::components::texts::texts;
use crate::model::first_run::Protect;
use crate::model::first_run::strings::protect::{self as notices, Placed};
use crate::model::first_run::strings::{self, SetupStep};
use crate::text::common::words as common;
use crate::text::first_run::{protect as key, steps};

/// The question "Use password only?" over a screen. The safe answer is
/// "Cancel": it has the focus, and the close button and the backdrop give it
/// too. Only "Use password only" lowers the protection.
#[component]
pub(crate) fn LowerTierDialog(cancel: Control, confirm: Control) -> Element {
    let words = texts();
    rsx! {
        Dialog {
            title: words.plain(key::LOWER_TITLE),
            backdrop: Backdrop::SeeThrough,
            dismiss: cancel.form(),
            actions: rsx! {
                ActionButton {
                    form: cancel.form(),
                    kind: ButtonKind::Neutral,
                    label: words.plain(key::LOWER_CANCEL),
                    autofocus: true,
                }
                ActionButton {
                    form: confirm.form(),
                    kind: ButtonKind::Primary,
                    label: words.plain(key::LOWER_CONFIRM),
                }
            },
            p { "{words.plain(key::LOWER_BODY)}" }
        }
        Act { control: cancel }
        Act { control: confirm }
    }
}

/// The state of a field of the form: off while the backend checks, in its
/// error state when the last submit left a sentence under it.
const fn field_state(busy: bool, refused: bool) -> FieldState {
    if busy {
        FieldState::Disabled
    } else if refused {
        FieldState::Error
    } else {
        FieldState::Ready
    }
}

/// The screen in the state `state`. `generation` is the key of the password
/// form: a new value gives a new form with empty fields.
#[component]
pub fn ProtectView(state: Protect, generation: u64) -> Element {
    let flow = use_context::<Flow>();
    let words = texts();
    let (notice, show_password, show_repeat, dialog, lower, busy) = match state {
        Protect::Editing(form) => (
            form.notice,
            form.reveal.password,
            form.reveal.repeat,
            form.dialog,
            form.offers_lower_tier(),
            false,
        ),
        Protect::Checking => (None, false, false, false, false, true),
    };
    let (note, password_refused, repeat_refused) = match notice.map(notices::notice) {
        Some(Placed::Note(note)) => (Some(note), None, None),
        Some(Placed::PasswordHelp(help)) => (None, Some(help), None),
        Some(Placed::RepeatHelp(help)) => (None, None, Some(help)),
        None => (None, None, None),
    };
    // While the key store cannot answer, the screen offers the lower level in
    // the place of Back and names its main button "Try again".
    let (second, second_label, main_label) = if lower {
        (
            Control::ProtectLowerAsk,
            key::USE_PASSWORD_ONLY_INSTEAD,
            common::TRY_AGAIN,
        )
    } else {
        (Control::ProtectBack, common::BACK, common::CONTINUE)
    };
    rsx! {
        GateCard { width: GateWidth::Regular,
            StepLine { text: words.words(steps::STEP, &strings::step_line(SetupStep::Protect)) }
            GateTitle { text: words.plain(key::TITLE) }
            // Not built yet: show the protection level before the account
            // exists, and offer the choice of no password where it applies.
            Unbuilt { part: strings::PROTECTION_LEVEL }
            if let Some(notice) = note {
                NoticeBox { notice }
            }
            // One keyed item: a new generation replaces the form, so its
            // fields come back empty.
            for generation in std::iter::once(generation) {
                form {
                    key: "{generation}",
                    id: Control::ProtectContinue.form(),
                    class: "stack",
                    onsubmit: move |event: FormEvent| flow.submit(Control::ProtectContinue, &event),
                    SecretField {
                        name: forms::PASSWORD,
                        label: words.plain(key::PASSWORD_LABEL),
                        shape: SecretShape::Password,
                        revealed: show_password,
                        reveal_name: words.plain(common::SHOW_PASSWORD),
                        ontoggle: move |()| flow.toggle(Toggle::Password),
                        help: words.plain(password_refused.unwrap_or(key::PASSWORD_HELP)),
                        state: field_state(busy, password_refused.is_some()),
                    }
                    // Not built yet: check the strength of the password, and
                    // name the character that cannot be used.
                    Unbuilt { part: strings::PASSWORD_STRENGTH }
                    SecretField {
                        name: forms::PASSWORD_REPEAT,
                        label: words.plain(key::REPEAT_LABEL),
                        shape: SecretShape::Password,
                        revealed: show_repeat,
                        reveal_name: words.plain(key::SHOW_REPEAT),
                        ontoggle: move |()| flow.toggle(Toggle::Repeat),
                        placeholder: words.plain(key::REPEAT_PLACEHOLDER),
                        help: repeat_refused.map(|help| words.plain(help)),
                        state: field_state(busy, repeat_refused.is_some()),
                    }
                    Footer {
                        start: rsx! {
                            ActionButton {
                                form: second.form(),
                                kind: ButtonKind::Ghost,
                                label: words.plain(second_label),
                                busy,
                            }
                        },
                        end: rsx! {
                            Button { kind: ButtonKind::Primary, label: words.plain(main_label), busy }
                        },
                    }
                }
            }
        }
        Act { control: Control::ProtectBack }
        Act { control: Control::ProtectLowerAsk }
        if dialog {
            LowerTierDialog {
                cancel: Control::ProtectLowerCancel,
                confirm: Control::ProtectLowerConfirm,
            }
        }
    }
}
