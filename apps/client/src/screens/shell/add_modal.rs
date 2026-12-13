// SPDX-License-Identifier: AGPL-3.0-only
//! The add flow as a dialog over the shell (architecture 6.3): on the left
//! the way to find the person, by username or by the card they sent; on the
//! right the own card, to send to them.
//!
//! Nothing is stored before "Add". A search result and a card read show who
//! it is first; "Add" is the one press that stores a contact, and the card
//! that follows shows the safety number to compare.

use dioxus::prelude::*;

use super::card_column::CardColumn;
use super::handlers::{FieldForm, ShellControl, found_form};
use super::parts::FramedLine;
use super::who_is_this::{AddedView, Preview, offers_compare};
use super::{Desk, Fixed};
use crate::components::action::ActionButton;
use crate::components::avatar::{Avatar, AvatarSize, initial_of};
use crate::components::button::{Button, ButtonKind};
use crate::components::chip::{Chip, ChipKind};
use crate::components::dialog::{Backdrop, Dialog};
use crate::components::field::{Field, FieldState};
use crate::components::icon::{Icon, IconName, IconSize};
use crate::components::untrusted::{Untrusted, attr_text};
use crate::components::user_colour::UserColour;
use crate::model::shell::strings::FULL_HANDLE;
use crate::model::shell::strings::add::{
    self as text, FindPlaced, NOT_UNIQUE, NOT_UNIQUE_TITLE, fingerprint, result_line,
};
use crate::model::shell::strings::trust::{SEND_MESSAGE, TYPE_NUMBER};
use crate::model::shell::{AddFlow, AddPhase, AddStep, OwnCard, Way};
use crate::port::chat::{Found, SearchText};
use crate::screens::shell::bridge::{NoticeBox, Unbuilt};

/// The add flow `flow`, with the own card `card` beside it.
#[component]
pub fn AddModal(flow: AddFlow, card: OwnCard) -> Element {
    let actions = actions(&flow.phase);
    rsx! {
        Dialog {
            title: text::TITLE,
            backdrop: Backdrop::SeeThrough,
            dismiss: ShellControl::CloseAdd.form().unwrap_or_default(),
            actions,
            div { class: "add-columns",
                div { class: "add-main",
                    match flow.phase {
                        AddPhase::Chosen { chosen, step, .. } => rsx! {
                            Preview {
                                name: chosen.username.text().to_owned(),
                                hex: chosen.hex.digits().to_owned(),
                                colour: UserColour::of(chosen.account.bytes()),
                                step,
                            }
                        },
                        AddPhase::CardRead { card, step } => rsx! {
                            p { class: "add-card-for", "{text::CARD_FOR}" }
                            Preview {
                                hex: card.hex.digits().to_owned(),
                                colour: UserColour::of(card.account.bytes()),
                                step,
                            }
                        },
                        AddPhase::Added { added, check } => rsx! {
                            AddedView { added, check }
                        },
                        phase => rsx! {
                            Ways { way: flow.way }
                            match flow.way {
                                Way::Username => rsx! { SearchPart { phase } },
                                Way::Card => rsx! { PastePart { phase } },
                            }
                        },
                    }
                }
                CardColumn { card }
            }
        }
        Fixed { control: ShellControl::CloseAdd }
        Fixed { control: ShellControl::WayUsername }
        Fixed { control: ShellControl::WayCard }
        Fixed { control: ShellControl::Back }
        Fixed { control: ShellControl::AddConfirm }
    }
}

/// The foot of the dialog in `phase`: Back and Add before an add, Back, the
/// comparison and "Send a message" after it, nothing on a form.
fn actions(phase: &AddPhase) -> Element {
    match phase {
        AddPhase::Chosen { chosen, step, .. } => {
            let label = format!(
                "{}{}{}",
                text::ADD_NAMED.before,
                attr_text(chosen.username.text()),
                text::ADD_NAMED.after.unwrap_or_default()
            );
            add_actions(label, *step)
        }
        AddPhase::CardRead { step, .. } => add_actions(text::ADD_CARD.to_owned(), *step),
        AddPhase::Added { added, check } => {
            let name = added.contact.name.text();
            let compare = offers_compare(*check, added.contact.trust).then(|| {
                format!(
                    "{}{}{}",
                    TYPE_NUMBER.before,
                    attr_text(name),
                    TYPE_NUMBER.after.unwrap_or_default()
                )
            });
            rsx! {
                ActionButton { form: back(), kind: ButtonKind::Ghost, label: text::BACK }
                if let Some(label) = compare {
                    ActionButton {
                        form: ShellControl::Compare.form().unwrap_or_default(),
                        kind: ButtonKind::Neutral,
                        label,
                    }
                }
                ActionButton {
                    form: ShellControl::SendMessage.form().unwrap_or_default(),
                    kind: ButtonKind::Primary,
                    label: SEND_MESSAGE,
                }
                Fixed { control: ShellControl::Compare }
                Fixed { control: ShellControl::SendMessage }
            }
        }
        AddPhase::Idle
        | AddPhase::Searching(_)
        | AddPhase::Results { .. }
        | AddPhase::NotFound(_)
        | AddPhase::FindRefused { .. }
        | AddPhase::Reading
        | AddPhase::PasteRefused(_) => rsx! {},
    }
}

/// The form of Back.
fn back() -> &'static str {
    ShellControl::Back.form().unwrap_or_default()
}

/// Back, and the add labelled `label`, busy while it runs.
fn add_actions(label: String, step: AddStep) -> Element {
    rsx! {
        ActionButton { form: back(), kind: ButtonKind::Ghost, label: text::BACK }
        ActionButton {
            form: ShellControl::AddConfirm.form().unwrap_or_default(),
            kind: ButtonKind::Primary,
            label,
            busy: step == AddStep::Adding,
        }
    }
}

/// The two ways: by username and by card.
#[component]
fn Ways(way: Way) -> Element {
    let pressed = |on: bool| if on { "true" } else { "false" };
    let class = |on: bool| if on { "segment on" } else { "segment" };
    let by_name = way == Way::Username;
    rsx! {
        div { class: "segments", role: "group", "aria-label": text::WAYS,
            button {
                r#type: "submit",
                class: class(by_name),
                form: ShellControl::WayUsername.form(),
                "aria-pressed": pressed(by_name),
                "{text::WAY_USERNAME}"
            }
            button {
                r#type: "submit",
                class: class(!by_name),
                form: ShellControl::WayCard.form(),
                "aria-pressed": pressed(!by_name),
                "{text::WAY_CARD}"
            }
        }
    }
}

/// The search by username in `phase`.
#[component]
fn SearchPart(phase: AddPhase) -> Element {
    let desk = use_context::<Desk>();
    let busy = matches!(phase, AddPhase::Searching(_));
    let (help, note) = match &phase {
        AddPhase::NotFound(_) => (Some(text::NOT_FOUND), None),
        AddPhase::FindRefused { fault, .. } => match text::find_fault(*fault) {
            FindPlaced::Help(help) => (Some(help), None),
            FindPlaced::Note(notice) => (None, Some(notice)),
        },
        _ => (None, None),
    };
    let state = if help.is_some() {
        FieldState::Error
    } else {
        FieldState::Ready
    };
    rsx! {
        form {
            id: FieldForm::Search.form(),
            class: "add-form",
            onsubmit: move |event: FormEvent| desk.submit(FieldForm::Search, &event),
            Field {
                name: FieldForm::Search.field(),
                label: text::SEARCH_LABEL,
                help: help.map(str::to_owned),
                state,
            }
            Button {
                kind: ButtonKind::Primary,
                label: if busy { text::SEARCHING } else { text::SEARCH },
                busy,
            }
        }
        // Not built yet: the search by full username.
        Unbuilt { part: FULL_HANDLE }
        if let Some(notice) = note {
            NoticeBox { notice }
        }
        if let AddPhase::Results { typed, found } = phase {
            Results { typed, found }
        }
    }
}

/// The accounts a search for `typed` found, none preselected.
#[component]
fn Results(typed: SearchText, found: Vec<Found>) -> Element {
    let desk = use_context::<Desk>();
    let (before, after) = result_line(found.len());
    let typed = typed.as_text().to_owned();
    rsx! {
        p { class: "add-count",
            "{before}"
            Untrusted { text: typed.clone() }
            "{after}"
        }
        div { class: "found-list",
            for (place, one) in found.into_iter().enumerate() {
                form {
                    key: "{place}",
                    id: found_form(place),
                    class: "action-form",
                    onsubmit: move |event: FormEvent| {
                        event.prevent_default();
                        desk.press(ShellControl::Pick(one.account));
                    },
                    button { r#type: "submit", class: "found-row",
                        Avatar {
                            initial: initial_of(one.username.text()),
                            size: AvatarSize::Px40,
                            colour: UserColour::of(one.account.bytes()),
                        }
                        span { class: "found-words",
                            span { class: "found-name",
                                Untrusted { text: one.username.text().to_owned() }
                            }
                            span { class: "found-fingerprint", "{fingerprint(one.hex.digits())}" }
                        }
                        Chip { kind: ChipKind::Warn, label: text::NOT_VERIFIED, icon: IconName::Alert }
                    }
                }
            }
        }
        div { class: "note warn", role: "note",
            Icon { name: IconName::Alert, size: IconSize::Px17 }
            div { class: "note-words",
                p { class: "note-title", "{NOT_UNIQUE_TITLE}" }
                p { class: "note-text",
                    FramedLine { framed: NOT_UNIQUE, name: typed }
                }
            }
        }
    }
}

/// The pasted card in `phase`.
#[component]
fn PastePart(phase: AddPhase) -> Element {
    let desk = use_context::<Desk>();
    let busy = phase == AddPhase::Reading;
    let refused = match phase {
        AddPhase::PasteRefused(fault) => Some(fault),
        _ => None,
    };
    // A refusal says why in the help of the field, and how to paste in the
    // line under it (`Contacts / card refused`).
    let (help, state) = match refused {
        Some(fault) => {
            let notice = text::paste_fault(fault);
            (
                format!("{} {}", notice.title, notice.text),
                FieldState::Error,
            )
        }
        None => (text::CARD_HELP.to_owned(), FieldState::Ready),
    };
    rsx! {
        form {
            id: FieldForm::Paste.form(),
            class: "add-form",
            onsubmit: move |event: FormEvent| desk.submit(FieldForm::Paste, &event),
            Field {
                name: FieldForm::Paste.field(),
                label: text::CARD_LABEL,
                help,
                state,
            }
            Button { kind: ButtonKind::Primary, label: text::READ_CARD, busy }
        }
        if refused.is_some() {
            p { class: "add-support", "{text::PASTE_WHOLE}" }
        }
    }
}
