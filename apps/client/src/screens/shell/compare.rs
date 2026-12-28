// SPDX-License-Identifier: AGPL-3.0-only
//! The comparison of the safety number ("Contacts / compare numbers"): the
//! own number, a field for the number on the other screen, Compare and Not
//! now. The account library compares; this view only hands the text over.

use dioxus::prelude::*;

use super::handlers::{FieldForm, ShellControl};
use super::parts::{LabelledName, SafetyBlock};
use super::{Desk, Fixed};
use crate::components::button::{Button, ButtonKind};
use crate::components::field::{Field, FieldState};
use crate::components::icon::{Icon, IconSize};
use crate::components::note::{NoteKind, NoticeBox};
use crate::components::texts::texts;
use crate::model::shell::Check;
use crate::model::shell::strings::add::number_fault as before_add_fault;
use crate::model::shell::strings::trust::number_fault;
use crate::port::chat::{NumberFault, SafetyNumber};
use crate::text::UserText;
use crate::text::shell::{add, trust as key};

/// The comparison with a contact, who sees the user as `own`. `number` is the
/// own number when this view shows it; `check` is where the comparison is. It
/// names nobody: the page around it says who the contact is. `before_add` when it
/// stands on the card of an account that is not added: its words call nobody a
/// contact, and there is no chat to speak of. The title `takes_focus` where a press
/// opens the comparison in the place of what the person was at.
#[component]
pub fn Compare(
    own: Option<UserText>,
    number: Option<SafetyNumber>,
    check: Check,
    #[props(default)] before_add: bool,
    #[props(default)] takes_focus: bool,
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
    let intro = if before_add {
        add::COMPARE_INTRO
    } else {
        key::COMPARE_INTRO
    };
    let refused = refused.map(|fault| {
        if before_add {
            before_add_fault(fault)
        } else {
            number_fault(fault)
        }
    });
    rsx! {
        section { class: "compare",
            h3 {
                class: "compare-title",
                tabindex: takes_focus.then_some("-1"),
                autofocus: takes_focus,
                "{words.plain(key::COMPARE_TITLE)}"
            }
            p { class: "compare-intro", "{words.plain(intro)}" }
            if let Some(number) = number {
                p { class: "compare-label", "{words.plain(key::YOUR_SCREEN)}" }
                SafetyBlock { number }
            }
            WhereNote { own }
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
                if let Some(notice) = refused {
                    // In a dialog it stands low, so the box that scrolls shows it.
                    div { class: "asked-again",
                        NoticeBox { notice }
                    }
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

/// Where the other person finds the number on their screen, a contact or the
/// sender of a request, and under it `own`, the name they see of the user, once
/// it is known. It stands under the words that ask to take the number over a call
/// and never in writing here. The name of the other person is not in it: a name
/// could read as an instruction of the app.
#[component]
pub fn WhereNote(own: Option<UserText>) -> Element {
    let kind = NoteKind::Info;
    rsx! {
        div { class: kind.class(), role: "note",
            Icon { name: kind.icon(), size: IconSize::Px17 }
            div { class: "note-words",
                p { class: "note-title", "{texts().plain(key::WHERE_TITLE)}" }
                p { class: "note-text", "{texts().plain(key::WHERE_TEXT)}" }
                if let Some(own) = own {
                    LabelledName { label: texts().plain(key::WHERE_SEEN_AS), name: own }
                }
            }
        }
    }
}
