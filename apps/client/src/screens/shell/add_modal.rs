// SPDX-License-Identifier: AGPL-3.0-only
//! The add flow as a dialog over the shell (architecture 6.3): on the left
//! the way to find the person, by username or by the card they sent; on the
//! right the own card, to send to them. The question before the add stands
//! alone.
//!
//! Nothing is stored before "Add". A search result and a card read show who
//! it is first, and what the owners of the nodes of the person see after the
//! add: reading a card asks no node. "Add" is the one press that stores a
//! contact, and the card that follows shows the safety number to compare. An
//! add that was refused because the keys of the account changed shows it
//! before, on the same card.

use dioxus::prelude::*;

use super::card_column::CardColumn;
use super::handlers::{FieldForm, ShellControl, found_form};
use super::parts::{
    LockWhile, NameLines, NodesNote, NotOfficialChip, TrustChip, WHO_AND_NODES, WHO_ID, late_name,
};
use super::who_is_this::{AddedView, Preview, offers_compare};
use super::{Desk, Fixed};
use crate::components::action::ActionButton;
use crate::components::avatar::{Avatar, AvatarSize, initial_of};
use crate::components::button::{Button, ButtonKind};
use crate::components::dialog::{Backdrop, Dialog};
use crate::components::doing::{Doing, Work};
use crate::components::field::{Field, FieldState};
use crate::components::icon::IconName;
use crate::components::note::{NoteKind, NoteLine, NoticeBox};
use crate::components::texts::texts;
use crate::components::user_colour::UserColour;
use crate::model::shell::official::{FOUND_TRUST, is_marked};
use crate::model::shell::strings::add::{
    CARD_NODES, FindPlaced, NOT_UNIQUE, PERSON_NODE, find_fault, paste_fault,
};
use crate::model::shell::{AddFlow, AddPhase, AddStep, Check, NoteSays, OwnCard, Way};
use crate::port::chat::{AddFault, Found};
use crate::text::UserText;
use crate::text::arguments::Counted;
use crate::text::common::words as common;
use crate::text::shell::{add as text, chat, trust};

/// The add flow `flow`, with the own card `card` beside it, except in the
/// question before the add. `own` is the own name as a contact sees it.
/// `compares` when the add was refused until the number of the person is
/// compared, and there is a place to compare it. `says` is the note on the name
/// before the add, and `shared` that another contact has a name like the one of
/// the contact just added.
#[component]
pub fn AddModal(
    flow: AddFlow,
    card: OwnCard,
    own: Option<UserText>,
    #[props(default)] compares: bool,
    says: NoteSays,
    shared: bool,
) -> Element {
    let desk = use_context::<Desk>();
    let words = texts();
    let actions = actions(&flow.phase, compares);
    let keys = flow.keys();
    let now = if flow.phase.is_adding() {
        Some(Work::AddingContact)
    } else {
        let failed = matches!(
            flow.phase,
            AddPhase::Chosen {
                step: AddStep::Refused(_),
                ..
            }
        );
        late_name(says, failed)
    };
    let with_card = !asks(&flow.phase);
    // "Try again" of the own card takes itself away: a failed card counts too.
    let failed_card = with_card && matches!(card, OwnCard::Failed(_));
    let step = step_of(&flow) * 2 + u8::from(failed_card);
    let tells_nodes = adds(&flow.phase);
    rsx! {
        Dialog {
            title: words.plain(text::TITLE),
            backdrop: Backdrop::SeeThrough,
            dismiss: ShellControl::CloseAdd.form().unwrap_or_default(),
            on_escape: move |()| desk.press(ShellControl::CloseAdd),
            focus_close: true,
            step,
            scrolls: true,
            about: if tells_nodes {
                Some(WHO_AND_NODES)
            } else {
                says_who(&flow.phase).then_some(WHO_ID)
            },
            actions,
            div { class: "add-columns",
                div { class: "add-main",
                    match flow.phase {
                        AddPhase::Chosen { chosen, step, .. } => rsx! {
                            Preview {
                                name: chosen.username,
                                number: chosen.number,
                                colour: UserColour::of(chosen.account.bytes()),
                                step,
                                keys,
                                compares,
                                own,
                                says,
                            }
                            if tells_nodes {
                                NodesNote {
                                    NoteLine { kind: NoteKind::Info, text: words.plain(PERSON_NODE) }
                                }
                            }
                        },
                        AddPhase::CardRead { card, step } => rsx! {
                            p { class: "add-card-for", "{words.plain(text::CARD_FOR)}" }
                            Preview {
                                number: card.number,
                                colour: UserColour::of(card.account.bytes()),
                                step,
                                keys,
                                compares,
                                own,
                            }
                            if tells_nodes {
                                NodesNote {
                                    NoticeBox { notice: CARD_NODES }
                                }
                            }
                        },
                        AddPhase::Added { added, check } => rsx! {
                            AddedView { added, check, own, shared }
                        },
                        phase => rsx! {
                            Ways { way: flow.way, busy: phase.is_busy() }
                            match flow.way {
                                Way::Username => rsx! { SearchPart { phase } },
                                Way::Card => rsx! { PastePart { phase } },
                            }
                        },
                    }
                    Doing { now }
                }
                if with_card {
                    CardColumn {}
                }
            }
        }
        Fixed { control: ShellControl::CloseAdd }
        Fixed { control: ShellControl::WayUsername }
        Fixed { control: ShellControl::WayCard }
        Fixed { control: ShellControl::Back }
        Fixed { control: ShellControl::AddConfirm }
    }
}

/// The step of the dialog in `flow`: another number when a control of the last
/// one is off or gone.
const fn step_of(flow: &AddFlow) -> u8 {
    match &flow.phase {
        AddPhase::Idle
        | AddPhase::NotFound(_)
        | AddPhase::FindRefused { .. }
        | AddPhase::PasteRefused(_) => 0,
        AddPhase::Searching(..) | AddPhase::Reading(_) => 1,
        AddPhase::Results { .. } => 2,
        AddPhase::Chosen { step, .. } | AddPhase::CardRead { step, .. } => match step {
            AddStep::Preview if flow.compared => 11,
            AddStep::Preview => 3,
            AddStep::Adding(_) => 4,
            AddStep::Refused(_) => 5,
            AddStep::Comparing { check, .. } => match check {
                Check::Idle | Check::Typing => 12,
                Check::Checking(_) => 13,
                Check::Refused(_) | Check::Done => 14,
            },
        },
        AddPhase::Added { check, .. } => match check {
            Check::Idle => 6,
            Check::Typing => 7,
            Check::Checking(_) => 8,
            Check::Refused(_) => 9,
            Check::Done => 10,
        },
    }
}

/// `true` when `phase` draws the box that says who the dialog is about.
const fn says_who(phase: &AddPhase) -> bool {
    match phase {
        AddPhase::Chosen { .. } | AddPhase::CardRead { .. } | AddPhase::Added { .. } => true,
        AddPhase::Idle
        | AddPhase::Searching(..)
        | AddPhase::Results { .. }
        | AddPhase::NotFound(_)
        | AddPhase::FindRefused { .. }
        | AddPhase::Reading(_)
        | AddPhase::PasteRefused(_) => false,
    }
}

/// `true` when `phase` asks whether to add the person, also after a refusal and
/// while the number is compared. The own card is not beside it, so the notes and
/// the buttons of the question stay in one view. The comparison is longer and
/// may scroll.
const fn asks(phase: &AddPhase) -> bool {
    matches!(phase, AddPhase::Chosen { .. } | AddPhase::CardRead { .. })
}

/// `true` when `phase` draws "Add": it can be pressed, or its add runs.
fn adds(phase: &AddPhase) -> bool {
    phase.is_adding() || phase.step().is_some_and(AddStep::offers_add)
}

/// The foot of the dialog in `phase`: Back and Add before an add, Back, the
/// comparison and "Send a message" after it, nothing on a form. No button holds
/// a name. `compares` as in [`AddModal`].
fn actions(phase: &AddPhase, compares: bool) -> Element {
    let words = texts();
    match phase {
        AddPhase::Chosen { .. } | AddPhase::CardRead { .. } => add_actions(phase, compares),
        AddPhase::Added { added, check } => {
            let compare = offers_compare(*check, added.contact.trust);
            rsx! {
                ActionButton { form: back(), kind: ButtonKind::Ghost, label: words.plain(common::BACK) }
                if compare {
                    ActionButton {
                        form: ShellControl::Compare.form().unwrap_or_default(),
                        kind: ButtonKind::Neutral,
                        label: words.plain(chat::COMPARE_NUMBER),
                    }
                }
                ActionButton {
                    form: ShellControl::SendMessage.form().unwrap_or_default(),
                    kind: ButtonKind::Primary,
                    label: words.plain(trust::SEND_MESSAGE),
                }
                Fixed { control: ShellControl::Compare }
                Fixed { control: ShellControl::SendMessage }
            }
        }
        AddPhase::Idle
        | AddPhase::Searching(..)
        | AddPhase::Results { .. }
        | AddPhase::NotFound(_)
        | AddPhase::FindRefused { .. }
        | AddPhase::Reading(_)
        | AddPhase::PasteRefused(_) => rsx! {},
    }
}

/// The form of Back.
fn back() -> &'static str {
    ShellControl::Back.form().unwrap_or_default()
}

/// Back, and the add, off while it runs. The flow cannot be closed then, so the
/// way to lock is there too. After a refusal for changed keys the same add would
/// be refused again, so it is not offered: the comparison of the number is, on
/// the message request of the person with `compares`, or on the card. While the
/// comparison is open its own buttons are there, and Back.
fn add_actions(phase: &AddPhase, compares: bool) -> Element {
    let words = texts();
    let busy = phase.is_adding();
    let here = matches!(
        phase.step(),
        Some(AddStep::Refused(AddFault::KeysToCompare))
    );
    rsx! {
        LockWhile { waiting: busy }
        ActionButton { form: back(), kind: ButtonKind::Ghost, label: words.plain(common::BACK) }
        if compares || here {
            ActionButton {
                form: ShellControl::Compare.form().unwrap_or_default(),
                kind: ButtonKind::Primary,
                label: words.plain(chat::COMPARE_NUMBER),
            }
            Fixed { control: ShellControl::Compare }
        }
        if adds(phase) {
            ActionButton {
                form: ShellControl::AddConfirm.form().unwrap_or_default(),
                kind: ButtonKind::Primary,
                label: words.plain(text::ADD_CARD),
                busy,
            }
        }
    }
}

/// The id of the element around the button whose words say which step runs.
const STEP_ID: &str = "add-step";

/// The two ways: by username and by card. While a step is `busy` they belong to
/// no form, so a press does nothing, and they keep the focus.
#[component]
fn Ways(way: Way, busy: bool) -> Element {
    let words = texts();
    let kind = if busy { "button" } else { "submit" };
    let form = |control: ShellControl| control.form().filter(|_| !busy);
    let pressed = |on: bool| if on { "true" } else { "false" };
    let class = |on: bool| if on { "segment on" } else { "segment" };
    let by_name = way == Way::Username;
    rsx! {
        div { class: "segments", role: "group", "aria-label": words.plain(text::WAYS),
            button {
                r#type: kind,
                class: class(by_name),
                form: form(ShellControl::WayUsername),
                "aria-disabled": busy.then_some("true"),
                "aria-describedby": busy.then_some(STEP_ID),
                "aria-pressed": pressed(by_name),
                "{words.plain(text::WAY_USERNAME)}"
            }
            button {
                r#type: kind,
                class: class(!by_name),
                form: form(ShellControl::WayCard),
                "aria-disabled": busy.then_some("true"),
                "aria-describedby": busy.then_some(STEP_ID),
                "aria-pressed": pressed(!by_name),
                "{words.plain(text::WAY_CARD)}"
            }
        }
    }
}

/// The search by username or full username in `phase`.
#[component]
fn SearchPart(phase: AddPhase) -> Element {
    let desk = use_context::<Desk>();
    let words = texts();
    let busy = matches!(phase, AddPhase::Searching(..));
    let (help, note) = match &phase {
        AddPhase::NotFound(_) => (Some(text::NOT_FOUND), None),
        AddPhase::FindRefused { fault, .. } => match find_fault(*fault) {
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
                label: words.plain(text::SEARCH_LABEL),
                help: help.map(|key| words.plain(key)),
                state,
            }
            div { id: STEP_ID,
                Button {
                    kind: ButtonKind::Primary,
                    label: words.plain(if busy { text::SEARCHING } else { text::SEARCH }),
                    busy,
                }
            }
        }
        if let Some(notice) = note {
            NoticeBox { notice }
        }
        if let AddPhase::Results { found, .. } = phase {
            Results { found }
        }
    }
}

/// The accounts a search found, none preselected.
#[component]
fn Results(found: Vec<Found>) -> Element {
    let desk = use_context::<Desk>();
    let words = texts();
    let count = u64::try_from(found.len()).unwrap_or(u64::MAX);
    rsx! {
        p { class: "add-count", {words.words(text::RESULT_LINE, &Counted { count }).to_string()} }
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
                            initial: initial_of(&UserText::new(one.username.text().to_owned())),
                            size: AvatarSize::Px40,
                            colour: UserColour::of(one.account.bytes()),
                        }
                        NameLines {
                            name: UserText::new(one.username.text().to_owned()),
                            number: one.number.clone(),
                        }
                        span { class: "found-chips",
                            TrustChip { trust: FOUND_TRUST }
                            if is_marked(Some(FOUND_TRUST), &one.username) {
                                NotOfficialChip {}
                            }
                        }
                    }
                }
            }
        }
        NoticeBox { notice: NOT_UNIQUE }
    }
}

/// The pasted card in `phase`.
#[component]
fn PastePart(phase: AddPhase) -> Element {
    let desk = use_context::<Desk>();
    let words = texts();
    let busy = matches!(phase, AddPhase::Reading(_));
    let refused = match phase {
        AddPhase::PasteRefused(fault) => Some(fault),
        _ => None,
    };
    // A refusal says why in the help of the field, and how to paste in the
    // line under it (`Contacts / card refused`).
    let (help, state) = match refused {
        Some(fault) => (words.plain(paste_fault(fault)), FieldState::Error),
        None => (words.plain(text::CARD_HELP), FieldState::Ready),
    };
    rsx! {
        form {
            id: FieldForm::Paste.form(),
            class: "add-form",
            onsubmit: move |event: FormEvent| desk.submit(FieldForm::Paste, &event),
            Field {
                name: FieldForm::Paste.field(),
                label: words.plain(text::CARD_LABEL),
                help,
                state,
            }
            div { id: STEP_ID,
                Button {
                    kind: ButtonKind::Primary,
                    label: words.plain(text::READ_CARD),
                    busy,
                    icon: IconName::Card,
                }
            }
        }
        if refused.is_some() {
            p { class: "add-support", "{words.plain(text::PASTE_WHOLE)}" }
        }
    }
}
