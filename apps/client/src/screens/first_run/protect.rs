// SPDX-License-Identifier: AGPL-3.0-only
//! Protect this device: the password of the new profile, typed twice. The
//! restore of an account shows the same screen with no line of the setup steps,
//! which count those of a new account.
//!
//! The two fields are secret fields in one form. Nothing is heard while the
//! person types: the form is read at each submit. A password that goes on
//! leaves a new form with empty fields, whatever the backend answers. One that
//! the submit itself refuses stays in its fields, masked again, to be
//! corrected. The other buttons of the screen belong to empty forms of their
//! own, so pressing them sends no field.

use dioxus::prelude::*;

use super::handlers::{Control, Toggle};
use super::unlock::level;
use super::{Act, Flow, forms};
use crate::components::action::ActionButton;
use crate::components::button::{Button, ButtonKind};
use crate::components::chip::Chip;
use crate::components::dialog::{Backdrop, Dialog, Opener};
use crate::components::field::FieldState;
use crate::components::gate::{Footer, GateCard, GateText, GateTitle, GateWidth, StepLine};
use crate::components::note::{Note, NoteKind, NoticeBox};
use crate::components::secret_field::{SecretField, SecretShape};
use crate::components::texts::texts;
use crate::model::first_run::strings::protect::{self as notices, Placed};
use crate::model::first_run::strings::{self, SetupStep};
use crate::model::first_run::{Protect, ProtectNotice, RevealField, Setup};
use crate::port::first_run::Tier;
use crate::text::common::words as common;
use crate::text::first_run::{protect as key, steps, unlock as unlock_key};

/// The question "Use password only?" over a screen. The safe answer is
/// "Cancel": it has the focus, and the close button, the backdrop and the
/// Escape key give it too. Only "Use password only" lowers the protection.
#[component]
pub(crate) fn LowerTierDialog(cancel: Control, confirm: Control) -> Element {
    let flow = use_context::<Flow>();
    let words = texts();
    rsx! {
        Dialog {
            title: words.plain(key::LOWER_TITLE),
            backdrop: Backdrop::SeeThrough,
            dismiss: cancel.form(),
            on_escape: move |()| flow.press(cancel),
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
/// form: a new value gives a new form with empty fields. `shows` is the key of
/// the Show controls over a form that stays, and `warned` the key of the repeat
/// field: the notice of a space at an end empties that field alone. `offered` is
/// the protection the device offered when the step opened: the chip shows it,
/// and no chip is drawn while it is not known.
#[component]
pub fn ProtectView(
    state: Protect,
    generation: u64,
    shows: u64,
    warned: bool,
    offered: Option<Tier>,
    setup: Setup,
) -> Element {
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
        Protect::Reading | Protect::Checking => (None, false, false, false, false, true),
    };
    let placed = notice.map(notices::notice);
    let (note, memory, repeat_refused) = match placed {
        Some(Placed::Note(note)) => (Some(note), None, None),
        Some(Placed::MemoryShort(memory)) => (None, Some(memory), None),
        Some(Placed::RepeatHelp(help)) => (None, None, Some(help)),
        Some(Placed::PasswordHelp(_) | Placed::CharacterHelp(_)) | None => (None, None, None),
    };
    // The sentence under the password field, and whether it is a refusal.
    let (password_help, password_refused) = match placed {
        Some(Placed::PasswordHelp(help)) => (words.plain(help), true),
        Some(Placed::CharacterHelp(position)) => (
            words.words(key::CHARACTER_HELP, &notices::character(position)),
            true,
        ),
        Some(Placed::Note(_) | Placed::MemoryShort(_) | Placed::RepeatHelp(_)) | None => {
            (words.plain(key::PASSWORD_HELP), false)
        }
    };
    let corrected = notice.and_then(ProtectNotice::to_correct);
    // After a creation that found no memory the password is asked for again,
    // and the main button says Retry.
    let asks_again = notice.is_some_and(ProtectNotice::asks_for_the_password_again);
    // While the key store cannot answer, the screen offers the lower level in
    // the place of Back and names its main button "Try again".
    let (second, second_label, main_label) = if lower {
        (
            Control::ProtectLowerAsk,
            key::USE_PASSWORD_ONLY_INSTEAD,
            common::TRY_AGAIN,
        )
    } else if asks_again {
        (Control::ProtectBack, common::BACK, unlock_key::RETRY)
    } else {
        (Control::ProtectBack, common::BACK, common::CONTINUE)
    };
    rsx! {
        GateCard { width: GateWidth::Regular, inert: dialog,
            if setup == Setup::NewAccount {
                StepLine { text: words.words(steps::STEP, &strings::step_line(SetupStep::Protect)) }
            }
            GateTitle { text: words.plain(key::TITLE) }
            if let Some((kind, label, icon)) = offered.map(|tier| level(&words, tier)) {
                div { class: "level",
                    Chip { kind, label, icon }
                }
            }
            if let Some(notice) = note {
                NoticeBox { notice }
            }
            if let Some(memory) = memory {
                Note {
                    kind: NoteKind::Warn,
                    title: words.plain(key::MEMORY_TITLE),
                    text: words.words(key::MEMORY_SHORT, &memory),
                }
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
                        help: password_help.clone(),
                        state: field_state(busy, password_refused),
                        autofocus: corrected == Some(RevealField::Password),
                        shows,
                    }
                    for warned in std::iter::once(warned) {
                        SecretField {
                            key: "{warned}",
                            name: forms::PASSWORD_REPEAT,
                            label: words.plain(key::REPEAT_LABEL),
                            shape: SecretShape::Password,
                            revealed: show_repeat,
                            reveal_name: words.plain(key::SHOW_REPEAT),
                            ontoggle: move |()| flow.toggle(Toggle::Repeat),
                            placeholder: words.plain(key::REPEAT_PLACEHOLDER),
                            help: repeat_refused.map(|help| words.plain(help)),
                            state: field_state(busy, repeat_refused.is_some()),
                            autofocus: corrected == Some(RevealField::Repeat),
                            shows,
                        }
                    }
                    if asks_again {
                        GateText { text: words.plain(unlock_key::RETRY_LINE) }
                    }
                    Footer {
                        start: rsx! {
                            Opener {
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
