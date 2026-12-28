// SPDX-License-Identifier: AGPL-3.0-only
//! The panel of the message request the person chose: who wrote, how far the
//! number was compared, the messages ([`request_texts`](super::request_texts)),
//! and the two choices.
//!
//! - "Accept" is off while the keys of the sender are marked as changed, and
//!   "Compare number" is then the main action.
//! - "Accept" is off until the messages of the request were read, and while
//!   they cannot be read: reading them again and the deletion are what is left.
//! - The comparison never shows the name of the sender, who chose it, and says
//!   where they find the number. That the numbers match is read aloud once, by
//!   the status region of the panel.
//! - A history with no room for the messages of the request is said here, beside
//!   the two ways to make room.

use dioxus::prelude::*;

use super::compare::WhereNote;
use super::handlers::{FieldForm, ShellControl};
use super::history::FullNotice;
use super::parts::{NotOfficialChip, SafetyBlock};
use super::request_texts::TextsPart;
use super::requests::{Mark, ReceivedLine, RequestChip, SenderName, is_marked};
use super::{Desk, Fixed};
use crate::components::action::ActionButton;
use crate::components::avatar::AvatarSize;
use crate::components::button::{Button, ButtonKind};
use crate::components::dialog::Opener;
use crate::components::doing::{Doing, Work};
use crate::components::field::{Field, FieldState};
use crate::components::note::NoticeBox;
use crate::components::spoken::spoken;
use crate::components::texts::texts;
use crate::model::shell::strings::SHARED_NAME;
use crate::model::shell::strings::requests::{KEYS_CHANGED, number_fault};
use crate::model::shell::{Check, Chosen, Full, Number, Texts};
use crate::port::chat::{NumberFault, RequestLine, RequestTrust};
use crate::text::UserText;
use crate::text::requests::{compare, request};
use crate::text::shell::{chat, trust};
use crate::text::spoken::SpokenWords;

/// The panel of the chosen request: who wrote, how far the number was
/// compared, the messages, and the two choices. `full` when an accept found no
/// room in the history, and `deletable` when there is a chat whose history can
/// go; `covered` when the add flow lies over it; `speaks` when no dialog has the
/// status region of the page; `today` is the local day of now; `own` is the own
/// name as the sender sees it; `shared` says that a contact has a name like the
/// one of the sender.
#[component]
pub fn Panel(
    chosen: Chosen,
    #[props(default)] full: Option<Full>,
    deletable: bool,
    covered: bool,
    speaks: bool,
    today: Option<u64>,
    own: Option<UserText>,
    shared: bool,
) -> Element {
    let words = texts();
    let line = chosen.line.clone();
    let changed = line.trust == RequestTrust::KeysChanged;
    let compared = line.trust == RequestTrust::Compared;
    let matched = compared && chosen.check == Check::Done;
    let comparing = changed
        && matches!(
            chosen.check,
            Check::Typing | Check::Checking(_) | Check::Refused(_)
        );
    let nothing = !changed && chosen.check == Check::Refused(NumberFault::NotChanged);
    rsx! {
        section { class: "request-panel",
            Who { line: line.clone(), today }
            div { class: "request-state",
                RequestChip { trust: line.trust }
                if is_marked(&line) {
                    NotOfficialChip {}
                }
                // The status region of the page, unless a dialog has it.
                if speaks {
                    Doing { now: matched.then_some(Work::NumbersMatched) }
                }
            }
            if shared {
                NoticeBox { notice: SHARED_NAME }
            }
            if compared {
                p { class: "request-hint", "{words.plain(request::MATCHED_TEXT)}" }
            }
            TextsPart { chosen: chosen.clone(), today }
            if changed {
                NoticeBox { notice: KEYS_CHANGED }
            }
            if nothing {
                NoticeBox { notice: number_fault(NumberFault::NotChanged) }
            }
            if let Some(kind) = full {
                FullNotice { kind, deletable }
            }
            if comparing && !covered {
                CompareNumber { number: chosen.number.clone(), check: chosen.check, own }
            } else {
                Choices { chosen: chosen.clone(), changed, covered }
            }
        }
    }
}

/// Who wrote: the name the sender chose, the account number and the time. The
/// number comes first in the page, for a screen reader, and is drawn under the
/// name.
#[component]
fn Who(line: RequestLine, today: Option<u64>) -> Element {
    let words = texts();
    let spoken_words = SpokenWords::of(&words);
    let label = words.plain(request::ACCOUNT_LABEL);
    let said = spoken(line.number.text(), &spoken_words);
    rsx! {
        header { class: "request-who",
            Mark { line: line.clone(), size: AvatarSize::Px52 }
            div { class: "request-words",
                span { class: "account-line",
                    span { "aria-hidden": "true", "{label} " }
                    // One tab stop: the number is read group by group.
                    span {
                        class: "request-number",
                        tabindex: "0",
                        lang: spoken_words.language().tag(),
                        "aria-label": "{label}: {said}",
                        span { "aria-hidden": "true", "{line.number.text()}" }
                    }
                }
                SenderName { name: line.name.clone() }
                if line.name.is_some() {
                    span { class: "request-time", "{words.plain(request::NAME_NOTE)}" }
                }
                ReceivedLine { first_seen_ms: line.first_seen_ms, today }
            }
        }
    }
}

/// "Accept" and "Delete"; before them "Compare number" when the keys of the
/// sender changed, and then "Accept" is off. `covered` when the add flow lies
/// over it: the form of a comparison is there then.
#[component]
fn Choices(chosen: Chosen, changed: bool, covered: bool) -> Element {
    let words = texts();
    let busy = chosen.checking();
    let accept_kind = if changed {
        ButtonKind::Neutral
    } else {
        ButtonKind::Primary
    };
    rsx! {
        // The notice over the choices says why messages that were not read stop an
        // accept.
        if changed {
            p { class: "request-hint", "{words.plain(request::KEYS_WAIT)}" }
        } else if !matches!(chosen.texts, Texts::Failed(_)) {
            p { class: "request-hint", "{words.plain(request::ACCEPT_HINT)}" }
        }
        div { class: "request-actions",
            if changed {
                ActionButton {
                    form: ShellControl::Compare.form().unwrap_or_default(),
                    kind: ButtonKind::Primary,
                    label: words.plain(chat::COMPARE_NUMBER),
                    busy,
                }
                if !covered {
                    Fixed { control: ShellControl::Compare }
                }
            }
            Opener {
                form: ShellControl::RequestAccept.form().unwrap_or_default(),
                kind: accept_kind,
                label: words.plain(request::ACCEPT),
                busy: busy || !chosen.may_accept(),
            }
            Opener {
                form: ShellControl::RequestDelete.form().unwrap_or_default(),
                kind: ButtonKind::Neutral,
                label: words.plain(request::DELETE),
                busy,
            }
            Fixed { control: ShellControl::RequestAccept }
            Fixed { control: ShellControl::RequestDelete }
        }
        p { class: "request-note", "{words.plain(request::DELETE_HINT)}" }
    }
}

/// The comparison of the number with the sender, in words that name nobody.
/// The account library compares; this view only hands the text over.
#[component]
fn CompareNumber(number: Number, check: Check, own: Option<UserText>) -> Element {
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
            h3 { class: "compare-title", "{words.plain(compare::TITLE)}" }
            p { class: "compare-intro", "{words.plain(compare::INTRO)}" }
            match number {
                Number::Hidden => rsx! {},
                Number::Loading(_) => rsx! {
                    p { class: "details-loading", "{words.plain(trust::NUMBER_LOADING)}" }
                },
                Number::Failed(fault) => rsx! {
                    NoticeBox { notice: number_fault(fault) }
                },
                Number::Shown(number) => rsx! {
                    p { class: "compare-label", "{words.plain(compare::NUMBER)}" }
                    SafetyBlock { number }
                },
            }
            WhereNote { own }
            form {
                id: FieldForm::Number.form(),
                class: "compare-form",
                onsubmit: move |event: FormEvent| desk.submit(FieldForm::Number, &event),
                Field {
                    name: FieldForm::Number.field(),
                    label: words.plain(trust::NUMBER_FIELD),
                    help: words.plain(trust::NUMBER_HELP),
                    state,
                }
                if let Some(fault) = refused {
                    NoticeBox { notice: number_fault(fault) }
                }
                div { class: "compare-actions",
                    Button { kind: ButtonKind::Primary, label: words.plain(trust::COMPARE), busy }
                    Button {
                        kind: ButtonKind::Ghost,
                        label: words.plain(trust::NOT_NOW),
                        form: ShellControl::NotNow.form(),
                        busy,
                    }
                }
            }
            Fixed { control: ShellControl::NotNow }
        }
    }
}
