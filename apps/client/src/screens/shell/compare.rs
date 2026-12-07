// SPDX-License-Identifier: AGPL-3.0-only
//! The comparison of the safety number ("Contacts / compare numbers"): the
//! own number, a field for the number on the other screen, Compare and Not
//! now. The account library compares; this view only hands the text over.

use dioxus::prelude::*;

use super::handlers::{FieldForm, ShellControl};
use super::parts::{FramedLine, NamedNote, SafetyBlock};
use super::{Desk, Fixed};
use crate::components::button::{Button, ButtonKind};
use crate::components::field::{Field, FieldState};
use crate::model::shell::Check;
use crate::model::shell::strings::trust::{
    COMPARE, COMPARE_INTRO, COMPARE_TITLE, NOT_NOW, NUMBER_FIELD, NUMBER_HELP, YOUR_SCREEN,
    number_fault,
};
use crate::port::chat::{NumberFault, SafetyNumber};

/// The comparison with the contact `name`. `number` is the own number when
/// this view shows it; `check` is where the comparison is.
#[component]
pub fn Compare(name: String, number: Option<SafetyNumber>, check: Check) -> Element {
    let desk = use_context::<Desk>();
    let busy = check == Check::Checking;
    let refused = match check {
        Check::Refused(fault) => Some(fault),
        Check::Idle | Check::Typing | Check::Checking | Check::Done => None,
    };
    let state = if refused == Some(NumberFault::Mismatch) {
        FieldState::Error
    } else {
        FieldState::Ready
    };
    rsx! {
        section { class: "compare",
            h3 { class: "compare-title",
                FramedLine { framed: COMPARE_TITLE, name: name.clone() }
            }
            p { class: "compare-intro",
                FramedLine { framed: COMPARE_INTRO, name: name.clone() }
            }
            if let Some(number) = number {
                p { class: "compare-label", "{YOUR_SCREEN}" }
                SafetyBlock { number }
            }
            form {
                id: FieldForm::Number.form(),
                class: "compare-form",
                onsubmit: move |event: FormEvent| desk.submit(FieldForm::Number, &event),
                Field {
                    name: FieldForm::Number.field(),
                    label: NUMBER_FIELD.to_owned(),
                    help: NUMBER_HELP.to_owned(),
                    state,
                }
                if let Some(fault) = refused {
                    NamedNote { notice: number_fault(fault), name }
                }
                div { class: "compare-actions",
                    Button { kind: ButtonKind::Primary, label: COMPARE, busy }
                    Button {
                        kind: ButtonKind::Ghost,
                        label: NOT_NOW,
                        form: ShellControl::NotNow.form(),
                        busy,
                    }
                }
            }
            Fixed { control: ShellControl::NotNow }
        }
    }
}
