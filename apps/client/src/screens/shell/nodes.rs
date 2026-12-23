// SPDX-License-Identifier: AGPL-3.0-only
//! The Nodes page of the settings: the entry node of the account, how it
//! answered when the page opened, and the form to use another node.
//!
//! The list shows the entry node with the name and port and the end of its id
//! as a label; the whole id is shown only where the person compares it: the
//! node that was reached for the first time, and the two ids of a node that
//! answered with another id than the one that was saved. A node that answered
//! with another id is never used without the question that asks the person to
//! say that the owner told them the id changed; the question starts on "Keep
//! the saved ID". Each whole id has a button that copies it, and the answer
//! stands under its box.
//!
//! Every name, port, id and address on the page comes from the account or from a
//! node, and is drawn as a text node only.

use dioxus::prelude::*;

use super::handlers::{FieldForm, ShellControl};
use super::parts::LockWhile;
use super::{Desk, Fixed};
use crate::components::action::ActionButton;
use crate::components::button::{Button, ButtonKind};
use crate::components::checkbox::Checkbox;
use crate::components::chip::{Chip, ChipKind};
use crate::components::dialog::{Backdrop, Dialog, Opener};
use crate::components::facts::{Fact, Facts};
use crate::components::field::{Field, FieldState};
use crate::components::icon::IconName;
use crate::components::note::{Note, NoteKind};
use crate::components::texts::texts;
use crate::model::first_run::NodePhase;
use crate::model::first_run::strings::node as notices;
use crate::model::node_copy::{NodeBox, NodeCopy};
use crate::model::shell::strings::nodes as words_of;
use crate::model::shell::strings::nodes::Chip as Tone;
use crate::model::shell::strings::{NODES_ADMIN, NODES_CLOSED, NODES_FILE};
use crate::model::shell::{NodeCheck, NodeEntryState, NodesPage, UseNew};
use crate::port::first_run::{
    CONFIRM_ID_CHARACTERS, NodeEntry, NodeId, NodeRefusal, ReachedNode, SavedNode,
};
use crate::screens::first_run::node::id_ends;
use crate::screens::first_run::{NoticeBox, Unbuilt};
use crate::screens::node_copy::NodeIdBox;
use crate::text::common::words as common;
use crate::text::first_run::node as first;
use crate::text::shell::nodes as key;
use crate::text::{Named, UserText};

/// Whether the form to use another node is open: the page then has a way back
/// and a title of its own.
#[must_use]
pub fn form_open(page: &NodesPage) -> bool {
    page.change.is_some()
}

/// The box of the whole ID `id` in the place `place`, with the form of its Copy
/// button.
#[component]
fn WholeId(id: NodeId, place: NodeBox, copy: Option<NodeCopy>) -> Element {
    let control = ShellControl::NodeIdCopy(place);
    rsx! {
        NodeIdBox { id, place, form: control.form().unwrap_or_default(), copy }
        Fixed { control }
    }
}

/// The page, in the state `page`. `copy` is the last press of a Copy button.
#[component]
pub fn NodesView(page: NodesPage, copy: Option<NodeCopy>) -> Element {
    let words = texts();
    rsx! {
        if page.change.is_some() {
            ChangeView { page: page.clone(), copy }
        } else {
            p { class: "settings-card-text", "{words.plain(key::INTRO)}" }
            ListView { page: page.clone(), copy }
        }
    }
}

/// The list: the entry node and what the account does about other nodes.
#[component]
fn ListView(page: NodesPage, copy: Option<NodeCopy>) -> Element {
    let words = texts();
    rsx! {
        if page.saved {
            NoticeBox { notice: words_of::SAVED }
        }
        match page.entry {
            NodeEntryState::Reading(_) => rsx! {
                p { class: "meter-note", "{words.plain(key::CHIP_CHECKING)}" }
            },
            NodeEntryState::NoNode => rsx! {
                p { class: "settings-card-text", "{words.plain(key::NO_NODE)}" }
                ChangeButton {}
            },
            NodeEntryState::Unreadable(_) => rsx! {
                NoticeBox { notice: words_of::UNREADABLE }
                ChangeButton {}
            },
            NodeEntryState::Saved { node, check } => rsx! {
                EntryCard { node, check, copy }
            },
        }
        section { class: "settings-card",
            h2 { class: "settings-card-title", "{words.plain(key::OTHERS_TITLE)}" }
            p { class: "settings-card-text", "{words.plain(key::OTHERS_NONE)}" }
            p { class: "settings-card-text", "{words.plain(key::KEEP)}" }
        }
        NoticeBox { notice: words_of::SWITCHING }
        Unbuilt { part: NODES_ADMIN }
        Fixed { control: ShellControl::NodeChange }
        Fixed { control: ShellControl::NodeNew }
    }
}

/// "Use another node as entry".
#[component]
fn ChangeButton() -> Element {
    let words = texts();
    rsx! {
        ActionButton {
            form: ShellControl::NodeChange.form().unwrap_or_default(),
            kind: ButtonKind::Neutral,
            label: words.plain(key::USE_ANOTHER),
        }
    }
}

/// The chip kind of a state.
pub(super) const fn chip_kind(tone: Tone) -> ChipKind {
    match tone {
        Tone::Good => ChipKind::Ok,
        Tone::Quiet => ChipKind::Line,
        Tone::Bad => ChipKind::Warn,
    }
}

/// The entry node: what it is called, how it answered and what can be done.
#[component]
fn EntryCard(node: SavedNode, check: NodeCheck, copy: Option<NodeCopy>) -> Element {
    let words = texts();
    let (tone, chip_label) = words_of::chip(&check);
    let notice = words_of::not_answering(&check);
    let different = matches!(check, NodeCheck::Different(_));
    let saved = node.id().clone();
    let mut rows = vec![Fact::new(
        words.plain(first::FACT_NAME),
        UserText::new(node.name_and_port().to_owned()),
    )];
    // The list labels an id with its end; the two ids of a node that answered
    // with another id are drawn whole, below.
    if !different {
        rows.push(id_ends(&saved));
    }
    rsx! {
        if let Some(notice) = notice {
            NoticeBox { notice }
        }
        section { class: "settings-card",
            h2 { class: "settings-card-title", "{words.plain(key::ENTRY_TITLE)}" }
            Chip { kind: chip_kind(tone), label: words.plain(chip_label) }
            Facts { rows }
            if let NodeCheck::Different(other) = check {
                WholeId { id: saved, place: NodeBox::Saved, copy: copy.clone() }
                WholeId { id: other.answered().clone(), place: NodeBox::Answered, copy }
                div { class: "actions",
                    Opener {
                        form: ShellControl::NodeNew.form().unwrap_or_default(),
                        kind: ButtonKind::Neutral,
                        label: words.plain(key::USE_NEW),
                    }
                    ChangeButton {}
                }
            } else {
                ChangeButton {}
            }
        }
    }
}

/// The form to use another node, in the phase it is in.
#[component]
fn ChangeView(page: NodesPage, copy: Option<NodeCopy>) -> Element {
    let words = texts();
    let Some(form) = page.change else {
        return rsx! {};
    };
    rsx! {
        ActionButton {
            form: ShellControl::NodeLeave.form().unwrap_or_default(),
            kind: ButtonKind::Ghost,
            label: words.plain(common::BACK),
        }
        p { class: "settings-card-text", "{words.plain(key::CHANGE_INTRO)}" }
        match form.phase {
            NodePhase::Typing { problem } => rsx! {
                TypingView { entry: form.entry, problem, checking: false }
            },
            NodePhase::Checking => rsx! {
                TypingView { entry: form.entry, problem: None, checking: true }
            },
            NodePhase::Reached(node) => rsx! {
                ReachedView { node, copy, saving: false }
            },
            NodePhase::Saving(node) => rsx! {
                ReachedView { node, copy, saving: true }
            },
        }
        Fixed { control: ShellControl::NodeLeave }
        Fixed { control: ShellControl::NodeUse }
    }
}

/// The field, the notice of a refusal and the buttons.
#[component]
fn TypingView(entry: NodeEntry, problem: Option<NodeRefusal>, checking: bool) -> Element {
    let desk = use_context::<Desk>();
    let words = texts();
    let notice = problem
        .as_ref()
        .and_then(|refusal| match notices::feedback(refusal) {
            notices::Feedback::Notice(notice) => Some(notice),
            notices::Feedback::Help(_) => None,
        });
    let state = if problem.is_some() {
        FieldState::Error
    } else {
        FieldState::Ready
    };
    let help = words_of::help(&entry, problem.as_ref());
    let check_label = if checking {
        words.plain(first::CHECKING_BUTTON)
    } else if problem.is_some() {
        words.plain(key::CHECK_AGAIN)
    } else {
        words.plain(key::CHECK)
    };
    rsx! {
        section { class: "settings-card",
            h2 { class: "settings-card-title", "{words.plain(key::NEW_TITLE)}" }
            if let Some(notice) = notice {
                NoticeBox { notice }
            }
            form {
                id: FieldForm::Node.form(),
                class: "stack",
                onsubmit: move |event: FormEvent| desk.submit(FieldForm::Node, &event),
                Field {
                    name: FieldForm::Node.field(),
                    label: words.plain(first::ADDRESS_LABEL),
                    placeholder: words.plain(first::ADDRESS_PLACEHOLDER),
                    help: words.plain(help),
                    value: UserText::new(entry.text().to_owned()),
                    state,
                    required: true,
                }
                Unbuilt { part: NODES_FILE }
                div { class: "actions",
                    ActionButton {
                        form: ShellControl::NodeLeave.form().unwrap_or_default(),
                        kind: ButtonKind::Ghost,
                        label: words.plain(key::CANCEL),
                    }
                    Button { kind: ButtonKind::Primary, label: check_label, busy: checking }
                }
            }
        }
        if checking {
            NoticeBox { notice: words_of::CHECKING }
        } else {
            NoticeBox { notice: words_of::STAYING }
        }
    }
}

/// The node that was reached: what the person is shown before saving it.
#[component]
fn ReachedView(node: ReachedNode, copy: Option<NodeCopy>, saving: bool) -> Element {
    let words = texts();
    let compare = node.is_to_compare();
    let rows = vec![Fact::new(
        words.plain(first::FACT_NAME),
        UserText::new(node.name_and_port().to_owned()),
    )];
    let see = if node.looked_up_by_name() {
        first::SEE_TEXT
    } else {
        first::SEE_TEXT_ADDRESS
    };
    rsx! {
        section { class: "settings-card",
            h2 { class: "settings-card-title", "{words.plain(key::NEW_TITLE)}" }
            Chip {
                kind: ChipKind::Ok,
                label: words.plain(first::REACHED_CHIP),
                icon: Some(IconName::Check),
            }
            Facts { rows }
            if compare {
                WholeId { id: node.id().clone(), place: NodeBox::Reached, copy }
            } else {
                Facts { rows: vec![id_ends(node.id())] }
            }
            p { class: "settings-card-text", "{words.plain(notices::reached_text(node.origin()))}" }
            if compare {
                p { class: "settings-card-text", "{words.plain(first::FIRST_TIME)}" }
            }
            div { class: "actions",
                ActionButton {
                    form: ShellControl::NodeLeave.form().unwrap_or_default(),
                    kind: ButtonKind::Ghost,
                    label: words.plain(key::CANCEL),
                }
                ActionButton {
                    form: ShellControl::NodeUse.form().unwrap_or_default(),
                    kind: ButtonKind::Primary,
                    label: words.plain(key::SAVE),
                    busy: saving,
                }
            }
        }
        NoticeBox { notice: words_of::OLD_MESSAGES }
        Note {
            kind: NoteKind::Info,
            title: words.plain(first::SEE_TITLE),
            text: words.plain(see),
        }
        Unbuilt { part: NODES_CLOSED }
    }
}

/// "Use the new node?": the saved id and the id that answered, whole, and the
/// box the person ticks when the owner told them the id changed. The safe
/// answer, "Keep the saved ID", has the focus; Escape, the cross and the
/// backdrop take it.
#[component]
pub fn UseNewDialog(question: UseNew, copy: Option<NodeCopy>) -> Element {
    let desk = use_context::<Desk>();
    let words = texts();
    let keep = ShellControl::NodeKeep.form().unwrap_or_default();
    let busy = question.saving.is_some();
    let answered = question.different.answered().clone();
    let last = UserText::new(answered.ending(CONFIRM_ID_CHARACTERS));
    rsx! {
        Dialog {
            title: words.plain(key::USE_NEW_TITLE),
            backdrop: Backdrop::SeeThrough,
            dismiss: keep,
            on_escape: move |()| desk.press(ShellControl::NodeKeep),
            step: u8::from(busy),
            actions: rsx! {
                LockWhile { waiting: busy }
                ActionButton {
                    form: keep,
                    kind: ButtonKind::Neutral,
                    label: words.plain(key::KEEP_SAVED),
                    autofocus: true,
                }
                Button {
                    kind: ButtonKind::Danger,
                    label: words.plain(key::USE_NEW),
                    form: FieldForm::UseNew.form(),
                    busy,
                }
            },
            p { "{words.plain(key::USE_NEW_TEXT)}" }
            WholeId {
                id: question.different.named().clone(),
                place: NodeBox::QuestionSaved,
                copy: copy.clone(),
            }
            WholeId { id: answered, place: NodeBox::QuestionNew, copy }
            form {
                id: FieldForm::UseNew.form(),
                class: "stack",
                onsubmit: move |event: FormEvent| desk.submit(FieldForm::UseNew, &event),
                Checkbox {
                    name: FieldForm::UseNew.field(),
                    label: words.attribute(key::USE_NEW_CONFIRM, &Named, &[last]),
                    required: true,
                }
            }
            if let Some(refusal) = question.problem {
                if let notices::Feedback::Notice(notice) = notices::feedback(&refusal) {
                    NoticeBox { notice }
                }
            }
        }
        Fixed { control: ShellControl::NodeKeep }
    }
}
