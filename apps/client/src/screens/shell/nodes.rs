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
//! the saved ID". The other saved nodes and their removal are in
//! `saved_nodes`. Each whole id has a button that copies it, and the answer
//! stands under its box.
//!
//! Every name, port, id and address on the page comes from the account or from a
//! node, and is drawn as a text node only.

use dioxus::prelude::*;

use super::handlers::{FieldForm, QuestionPress, ShellControl};
use super::parts::LockWhile;
use super::saved_nodes::{OtherNodes, RemoveDialog};
use super::{Desk, Fixed};
use crate::components::action::ActionButton;
use crate::components::button::{Button, ButtonKind};
use crate::components::checkbox::Checkbox;
use crate::components::chip::{Chip, ChipKind};
use crate::components::dialog::{Backdrop, Dialog, Opener};
use crate::components::facts::{Fact, Facts};
use crate::components::field::{Field, FieldState};
use crate::components::marker::Unbuilt;
use crate::components::node_id::id_ends;
use crate::components::note::{Note, NoteKind, NoticeBox, PersonNote};
use crate::components::texts::texts;
use crate::model::account_at::Without;
use crate::model::first_run::NodePhase;
use crate::model::first_run::strings::node as notices;
use crate::model::node_copy::{NodeBox, NodeCopy};
use crate::model::shell::strings::nodes as words_of;
use crate::model::shell::strings::{NODES_ADMIN, NODES_CLOSED, NODES_FILE};
use crate::model::shell::{
    NewStep, NodeCheck, NodeEntryState, NodeQuestion, NodesNews, NodesPage, UseNew,
};
use crate::port::first_run::{
    CONFIRM_ID_CHARACTERS, NodeEntry, NodeId, NodeRefusal, ReachedNode, SavedNode,
};
use crate::screens::account_question::{ASKING_ID, AccountQuestion, AskingText};
use crate::screens::node_copy::NodeIdBox;
use crate::screens::reached_node::{ReachedFacts, SeenByNode};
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
    let others = page.clone();
    rsx! {
        NewsView { news: page.news }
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
        OtherNodes { page: others }
        section { class: "settings-card",
            h2 { class: "settings-card-title", "{words.plain(key::OTHERS_TITLE)}" }
            p { class: "settings-card-text", "{words.plain(key::OTHERS_NONE)}" }
            p { class: "settings-card-text", "{words.plain(key::KEEP)}" }
        }
        NoticeBox { notice: words_of::SWITCHING }
        Unbuilt { part: NODES_ADMIN }
        Fixed { control: ShellControl::NodeChange }
        Fixed { control: ShellControl::NodeQuestion(QuestionPress::New) }
    }
}

/// The id of the notice of a node that was saved or removed: the title of the
/// page is described by it.
pub(super) const NEWS_ID: &str = "node-news";

/// `true` when the title of the page takes the focus: the button that was
/// pressed is gone, with the form or the question of the save or with the row
/// of the removed node.
#[must_use]
pub(super) fn title_takes_focus(page: &NodesPage) -> bool {
    !form_open(page)
        && matches!(
            page.news,
            NodesNews::Saved | NodesNews::Switched | NodesNews::Removed(_)
        )
}

/// What the last change came to.
#[component]
fn NewsView(news: NodesNews) -> Element {
    match news {
        NodesNews::None => rsx! {},
        NodesNews::Saved => rsx! {
            div { id: NEWS_ID,
                NoticeBox { notice: words_of::SAVED }
            }
        },
        NodesNews::Switched => rsx! {
            div { id: NEWS_ID,
                NoticeBox { notice: words_of::SWITCHED }
            }
        },
        NodesNews::Removed(node) => rsx! {
            div { id: NEWS_ID,
                PersonNote {
                    notice: words_of::REMOVED,
                    name: UserText::new(node.name_and_port().to_owned()),
                }
            }
        },
        NodesNews::NotRemoved(why) => rsx! {
            NoticeBox { notice: words_of::not_removed(why) }
        },
    }
}

/// Why a node was refused, in a box: nothing for a refusal that the help under
/// the field says.
#[component]
fn RefusedBox(refusal: NodeRefusal, can_remove: bool) -> Element {
    let words = texts();
    match words_of::refused(&refusal, can_remove) {
        notices::Feedback::Notice(notice) => rsx! {
            NoticeBox { notice }
        },
        notices::Feedback::Sentence(text) => rsx! {
            Note { kind: NoteKind::Warn, text: words.plain(text) }
        },
        notices::Feedback::Help(_) => rsx! {},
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

/// The entry node: what it is called, how it answered and what can be done.
#[component]
fn EntryCard(node: SavedNode, check: NodeCheck, copy: Option<NodeCopy>) -> Element {
    let words = texts();
    let (tone, chip_label) = words_of::chip(&check);
    let notice = words_of::not_answering(&check);
    let different = matches!(check, NodeCheck::Different(_));
    let saved = node.id().clone();
    let mut rows = vec![Fact::node(
        words.plain(first::FACT_NAME),
        UserText::new(node.name_and_port().to_owned()),
    )];
    // The list labels an id with its end; the two ids of a node that answered
    // with another id are drawn whole, below.
    if !different {
        rows.push(id_ends(&saved.label()));
    }
    rsx! {
        if let Some(notice) = notice {
            NoticeBox { notice }
        }
        section { class: "settings-card",
            h2 { class: "settings-card-title", "{words.plain(key::ENTRY_TITLE)}" }
            Chip { kind: ChipKind::of(tone), label: words.plain(chip_label) }
            Facts { rows }
            if let NodeCheck::Different(other) = check {
                WholeId { id: saved, place: NodeBox::Saved, copy: copy.clone() }
                WholeId { id: other.answered().clone(), place: NodeBox::Answered, copy }
                div { class: "actions",
                    Opener {
                        form: ShellControl::NodeQuestion(QuestionPress::New).form().unwrap_or_default(),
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
    let can_remove = page.can_remove();
    let switches = match page.change.as_ref().map(|form| &form.phase) {
        Some(
            NodePhase::Reached(node)
            | NodePhase::Asking(node)
            | NodePhase::Deciding(node, _)
            | NodePhase::Saving(node),
        ) => page.switches_to(node),
        Some(NodePhase::Typing { .. } | NodePhase::Checking) | None => false,
    };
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
                TypingView { entry: form.entry, problem, can_remove, checking: false }
            },
            NodePhase::Checking => rsx! {
                TypingView { entry: form.entry, problem: None, can_remove, checking: true }
            },
            // The question over the page is drawn beside it.
            NodePhase::Reached(node) | NodePhase::Deciding(node, _) => rsx! {
                ReachedView { node, copy, switches, asking: false, saving: false }
            },
            NodePhase::Asking(node) => rsx! {
                ReachedView { node, copy, switches, asking: true, saving: false }
            },
            NodePhase::Saving(node) => rsx! {
                ReachedView { node, copy, switches, asking: false, saving: true }
            },
        }
        Fixed { control: ShellControl::NodeLeave }
        Fixed { control: ShellControl::NodeUse }
    }
}

/// The field, the notice of a refusal and the buttons.
#[component]
fn TypingView(
    entry: NodeEntry,
    problem: Option<NodeRefusal>,
    can_remove: bool,
    checking: bool,
) -> Element {
    let desk = use_context::<Desk>();
    let words = texts();
    // The refusal says what to do about the current node.
    let elsewhere = problem == Some(NodeRefusal::AccountElsewhere);
    // A refused save says nothing against the typed address.
    let not_saved = problem.as_ref().is_some_and(NodeRefusal::is_of_the_save);
    let state = if problem.is_some() && !not_saved {
        FieldState::Error
    } else {
        FieldState::Ready
    };
    let help = (!not_saved).then(|| words.plain(words_of::help(&entry, problem.as_ref())));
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
            if let Some(refusal) = problem {
                if not_saved {
                    // The button that was pressed is gone, so the notice takes
                    // the focus: it is read first.
                    div { tabindex: "-1", autofocus: true,
                        RefusedBox { refusal, can_remove }
                    }
                } else {
                    RefusedBox { refusal, can_remove }
                }
            }
            form {
                id: FieldForm::Node.form(),
                class: "stack",
                onsubmit: move |event: FormEvent| desk.submit(FieldForm::Node, &event),
                Field {
                    name: FieldForm::Node.field(),
                    label: words.plain(first::ADDRESS_LABEL),
                    placeholder: words.plain(first::ADDRESS_PLACEHOLDER),
                    help,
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
        } else if !elsewhere {
            NoticeBox { notice: words_of::STAYING }
        }
    }
}

/// The node that was reached: what the person is shown before saving it.
/// `switches` is whether it is another node than the one the account keeps.
/// While the node is asked for the account (`asking`) only the button that saves
/// is off: "Back" and "Cancel" leave the page.
#[component]
fn ReachedView(
    node: ReachedNode,
    copy: Option<NodeCopy>,
    switches: bool,
    asking: bool,
    saving: bool,
) -> Element {
    let words = texts();
    let control = ShellControl::NodeIdCopy(NodeBox::Reached);
    rsx! {
        section { class: "settings-card",
            h2 { class: "settings-card-title", "{words.plain(key::NEW_TITLE)}" }
            ReachedFacts {
                node: node.clone(),
                compare: node.is_to_compare(),
                meaning: notices::reached_text(node.origin()),
                line: "settings-card-text",
                form: control.form().unwrap_or_default(),
                copy,
                Fixed { control }
            }
            if asking {
                AskingText { takes_focus: true }
            }
            div { class: "actions",
                ActionButton {
                    form: ShellControl::NodeLeave.form().unwrap_or_default(),
                    kind: ButtonKind::Ghost,
                    label: words.plain(key::CANCEL),
                }
                Opener {
                    form: ShellControl::NodeUse.form().unwrap_or_default(),
                    kind: ButtonKind::Primary,
                    label: words.plain(if asking { first::CHECKING_BUTTON } else { key::SAVE }),
                    busy: asking || saving,
                }
            }
        }
        if switches {
            NoticeBox { notice: words_of::OLD_MESSAGES }
        }
        SeenByNode { node }
        Unbuilt { part: NODES_CLOSED }
    }
}

/// The question about the node `node` that does not have the account, asked for
/// `why`, over the form or in the place of the question about the new ID.
#[component]
pub fn WithoutDialog(node: ReachedNode, why: Without) -> Element {
    let desk = use_context::<Desk>();
    let cancel = ShellControl::NodeQuestion(QuestionPress::StopWithout);
    rsx! {
        AccountQuestion {
            name: UserText::new(node.name_and_port().to_owned()),
            why,
            cancel: cancel.form().unwrap_or_default(),
            on_cancel: move |()| desk.press(cancel),
            form: FieldForm::UseWithout.form(),
            field: FieldForm::UseWithout.field(),
            on_use: move |event: FormEvent| desk.submit(FieldForm::UseWithout, &event),
        }
        Fixed { control: cancel }
    }
}

/// The question over the page. `can_remove`: the list behind it has a node that
/// can be removed.
#[component]
pub fn QuestionDialog(
    question: Box<NodeQuestion>,
    can_remove: bool,
    copy: Option<NodeCopy>,
) -> Element {
    match *question {
        NodeQuestion::UseNew(question) => rsx! {
            UseNewDialog { question, can_remove, copy }
        },
        NodeQuestion::Remove(question) => rsx! {
            RemoveDialog { question }
        },
    }
}

/// "Use the new node?": the saved id and the id that answered, whole, and the
/// box the person ticks when the owner told them the id changed. The safe
/// answer, "Keep the saved ID", has the focus, or the notice when the node was
/// not saved: the notice is read first then. Escape, the cross and the
/// backdrop take it, also while the node is asked for the account: only a save
/// that runs cannot be left.
#[component]
fn UseNewDialog(question: UseNew, can_remove: bool, copy: Option<NodeCopy>) -> Element {
    let desk = use_context::<Desk>();
    let words = texts();
    let keep = ShellControl::NodeQuestion(QuestionPress::KeepSaved)
        .form()
        .unwrap_or_default();
    let saving = matches!(question.step, NewStep::Saving(_));
    let asking = matches!(question.step, NewStep::Asking(_));
    let answered = question.different.answered().clone();
    let last = UserText::new(answered.ending(CONFIRM_ID_CHARACTERS));
    rsx! {
        Dialog {
            title: words.plain(key::USE_NEW_TITLE),
            backdrop: Backdrop::SeeThrough,
            dismiss: keep,
            on_escape: move |()| desk.press(ShellControl::NodeQuestion(QuestionPress::KeepSaved)),
            step: u8::from(saving),
            scrolls: true,
            actions: rsx! {
                LockWhile { waiting: saving }
                // The button that was pressed goes off while the node is asked, so
                // this one is drawn again and takes the focus.
                for drawn in [asking] {
                    Button {
                        key: "{drawn}",
                        form: keep,
                        kind: ButtonKind::Neutral,
                        label: words.plain(key::KEEP_SAVED),
                        autofocus: question.problem.is_none(),
                        described: drawn.then(|| ASKING_ID.to_owned()),
                    }
                }
                Button {
                    kind: ButtonKind::Danger,
                    label: words.plain(key::USE_NEW),
                    form: FieldForm::UseNew.form(),
                    busy: asking || saving,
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
            if asking {
                AskingText { takes_focus: false }
            }
            if let Some(refusal) = question.problem {
                // It has the focus, so the box that scrolls shows it.
                div { class: "asked-again", tabindex: "-1", autofocus: true,
                    RefusedBox { refusal, can_remove }
                }
            }
        }
        Fixed { control: ShellControl::NodeQuestion(QuestionPress::KeepSaved) }
    }
}
