// SPDX-License-Identifier: AGPL-3.0-only
//! The comparison of the safety number ("Contacts / compare numbers"): the
//! own number, a field for the number on the other screen, Compare and Not
//! now. The account library compares; this view only hands the text over.

use dioxus::prelude::*;

use super::handlers::{FieldForm, ShellControl};
use super::parts::{LineView, PersonNote, SafetyBlock};
use super::{Desk, Fixed};
use crate::components::button::{Button, ButtonKind};
use crate::components::field::{Field, FieldState};
use crate::components::icon::{Icon, IconSize};
use crate::components::note::NoteKind;
use crate::components::texts::texts;
use crate::model::shell::Check;
use crate::model::shell::strings::Line;
use crate::model::shell::strings::trust::number_fault;
use crate::port::chat::{NumberFault, SafetyNumber};
use crate::text::UserText;
use crate::text::shell::trust as key;

/// The comparison with the contact `name`, who sees this person as `own`.
/// `number` is the own number when this view shows it; `check` is where the
/// comparison is.
#[component]
pub fn Compare(
    name: UserText,
    own: Option<UserText>,
    number: Option<SafetyNumber>,
    check: Check,
) -> Element {
    let desk = use_context::<Desk>();
    let words = texts();
    let busy = matches!(check, Check::Checking(_));
    let refused = match check {
        Check::Refused(fault) => Some(fault),
        Check::Idle | Check::Typing | Check::Checking(_) | Check::Done => None,
    };
    let state = if refused == Some(NumberFault::Mismatch) {
        FieldState::Error
    } else {
        FieldState::Ready
    };
    rsx! {
        section { class: "compare",
            h3 { class: "compare-title",
                LineView { line: Line::Named(key::COMPARE_TITLE), name: name.clone() }
            }
            p { class: "compare-intro",
                LineView { line: Line::Named(key::COMPARE_INTRO), name: name.clone() }
            }
            if let Some(number) = number {
                p { class: "compare-label", "{words.plain(key::YOUR_SCREEN)}" }
                SafetyBlock { number }
            }
            if let Some(own) = own {
                WhereNote { own }
            }
            form {
                id: FieldForm::Number.form(),
                class: "compare-form",
                onsubmit: move |event: FormEvent| desk.submit(FieldForm::Number, &event),
                Field {
                    name: FieldForm::Number.field(),
                    label: words.plain(key::NUMBER_FIELD),
                    help: words.plain(key::NUMBER_HELP),
                    state,
                }
                if let Some(fault) = refused {
                    PersonNote { notice: number_fault(fault), name }
                }
                div { class: "compare-actions",
                    Button { kind: ButtonKind::Primary, label: words.plain(key::COMPARE), busy }
                    Button {
                        kind: ButtonKind::Ghost,
                        label: words.plain(key::NOT_NOW),
                        form: ShellControl::NotNow.form(),
                        busy,
                    }
                }
            }
            Fixed { control: ShellControl::NotNow }
        }
    }
}

/// Where the contact finds the number on their screen: their row "Verify" with
/// `own`, the name they see of this person. It stands under the words that ask
/// to take the number over a call and never over this chat. The name of the
/// contact is not in it: a name could read as an instruction of the app.
#[component]
fn WhereNote(own: UserText) -> Element {
    let kind = NoteKind::Info;
    rsx! {
        div { class: kind.class(), role: "note",
            Icon { name: kind.icon(), size: IconSize::Px17 }
            div { class: "note-words",
                p { class: "note-title", "{texts().plain(key::WHERE_TITLE)}" }
                p { class: "note-text",
                    LineView { line: Line::Named(key::WHERE_TEXT), name: own }
                }
            }
        }
    }
}
