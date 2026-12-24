// SPDX-License-Identifier: AGPL-3.0-only
//! Choose a node: the node is typed as a name and a port (or as the long
//! address that names its id), reached, shown with the id its handshake
//! proved, and used when the person presses "Use this node".
//!
//! `NodeFormBody` draws the form in each of its phases and serves the node
//! step and the retry after a publication that failed. After an unlock the
//! same screen asks for the node of an opened account that keeps none: only the
//! head differs, with no line of the setup steps, a sentence that says the
//! account is open, and a notice when the node it keeps could not be read. The
//! restore of an account asks for the node that has it, also with no step line.
//!
//! The id of a node that nothing named before is drawn whole, in groups of
//! four, to be compared with the one the owner gave, with a button that copies
//! it. A node whose id was named
//! by the typed address or by the account shows its end only, as the label of a
//! node that was already compared. An id the settings file lists is no such
//! name: that node is drawn with its whole id.

use dioxus::prelude::*;

use super::handlers::Control;
use super::{Act, Flow, NoticeBox, Unbuilt, forms};
use crate::components::action::ActionButton;
use crate::components::button::{Button, ButtonKind};
use crate::components::chip::{Chip, ChipKind};
use crate::components::facts::{Fact, Facts};
use crate::components::field::{Field, FieldState};
use crate::components::gate::{Footer, GateCard, GateText, GateTitle, GateWidth, StepLine};
use crate::components::icon::IconName;
use crate::components::marker::MarkerKind;
use crate::components::note::{Note, NoteKind};
use crate::components::texts::texts;
use crate::model::first_run::strings::node::{self as notices, Feedback};
use crate::model::first_run::strings::{self, SetupStep, finishing};
use crate::model::first_run::{NodeFor, NodeForm, NodePhase, NodeStep};
use crate::model::node_copy::{NodeBox, NodeCopy};
use crate::model::shell::strings::nodes::UNREADABLE;
use crate::port::first_run::{NodeEntry, NodeId, NodeRefusal, ReachedNode};
use crate::screens::node_copy::NodeIdBox;
use crate::text::common::words as common;
use crate::text::first_run::{node as key, not_publishable, restore, steps};
use crate::text::{Key, NoArgs, UserText};

/// The characters at the end of an id that name a node already compared.
pub(crate) const ID_LABEL_CHARACTERS: usize = 5;

/// The controls of a node form: the node step and the retry each have their
/// own, so an answer finds the screen that asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct NodeControls {
    /// "Connect", with the field.
    pub connect: Control,
    /// "Use this node".
    pub use_node: Control,
    /// "Back", where the form has a way back.
    pub back: Option<Control>,
    /// Which node the form asks for: it picks the words.
    pub asks_for: AsksFor,
}

/// Which node a form asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AsksFor {
    /// Any node the person chooses.
    AnyNode,
    /// Another address of the one node the account is set up for.
    TheSameNode,
}

/// The controls of the node step.
pub(crate) const STEP_CONTROLS: NodeControls = NodeControls {
    connect: Control::NodeConnect,
    use_node: Control::NodeUse,
    back: Some(Control::NodeBack),
    asks_for: AsksFor::AnyNode,
};

/// The controls of the retry after a publication that failed.
pub(crate) const RETRY_CONTROLS: NodeControls = NodeControls {
    connect: Control::FinishingNodeConnect,
    use_node: Control::FinishingNodeUse,
    back: None,
    asks_for: AsksFor::AnyNode,
};

/// The controls of the form for another address of the node of an account that
/// was not confirmed.
pub(crate) const OTHER_ADDRESS_CONTROLS: NodeControls = NodeControls {
    connect: Control::FinishingNodeConnect,
    use_node: Control::FinishingNodeUse,
    back: Some(Control::FinishingAddressBack),
    asks_for: AsksFor::TheSameNode,
};

/// The field of a node form: what the person typed last, and under it the
/// help. The typed text is untrusted; it goes into the field as its value and
/// is never markup.
#[component]
fn AddressField(entry: NodeEntry, help: Option<Key<NoArgs>>, refused: bool) -> Element {
    let words = texts();
    let state = if refused {
        FieldState::Error
    } else {
        FieldState::Ready
    };
    rsx! {
        Field {
            name: forms::NODE_ADDRESS,
            label: words.plain(key::ADDRESS_LABEL),
            placeholder: words.plain(key::ADDRESS_PLACEHOLDER),
            help: help.map(|help| words.plain(help)),
            value: UserText::new(entry.text().to_owned()),
            state,
            required: true,
        }
    }
}

/// The node form in the phase it is in. `children` is drawn under the notice of
/// a refusal, above the field. `failed` draws the field as refused, but for a
/// save that was refused: the node was reached at that address.
///
/// `another` names the button "Choose another node", for a node that takes no
/// new accounts: the person is not asked to connect to it again.
///
/// `copy` is the last press of the Copy button beside a whole ID.
///
/// A phase that waits for the backend draws the field as it was, with its
/// button busy; a refusal never draws a node.
#[component]
pub(crate) fn NodeFormBody(
    form: NodeForm,
    controls: NodeControls,
    #[props(default)] failed: bool,
    #[props(default)] another: bool,
    #[props(default)] copy: Option<NodeCopy>,
    children: Element,
) -> Element {
    match form.phase {
        NodePhase::Typing { problem } => rsx! {
            TypingForm {
                entry: form.entry,
                problem,
                controls,
                failed,
                another,
                checking: false,
                {children}
            }
        },
        NodePhase::Checking => rsx! {
            TypingForm {
                entry: form.entry,
                problem: None,
                controls,
                failed,
                another,
                checking: true,
                {children}
            }
        },
        NodePhase::Reached(node) => rsx! {
            ReachedView { node, controls, copy, saving: false }
        },
        NodePhase::Saving(node) => rsx! {
            ReachedView { node, controls, copy, saving: true }
        },
    }
}

/// `true` when the form shows a node that was reached, which has no sentence
/// of the head over it.
#[must_use]
pub(crate) const fn shows_a_node(form: &NodeForm) -> bool {
    matches!(form.phase, NodePhase::Reached(_) | NodePhase::Saving(_))
}

/// The open form: the notice of a refusal, the field and the buttons.
#[component]
fn TypingForm(
    entry: NodeEntry,
    problem: Option<NodeRefusal>,
    controls: NodeControls,
    failed: bool,
    another: bool,
    checking: bool,
    children: Element,
) -> Element {
    let flow = use_context::<Flow>();
    let words = texts();
    let feedback = problem.as_ref().map(|refusal| match controls.asks_for {
        AsksFor::AnyNode => notices::feedback(refusal),
        AsksFor::TheSameNode => finishing::other_address_feedback(refusal),
    });
    let (notice, help) = match feedback {
        Some(Feedback::Notice(notice)) => (Some(rsx! { NoticeBox { notice } }), key::ADDRESS_HELP),
        Some(Feedback::Sentence(text)) => (
            Some(rsx! { Note { kind: NoteKind::Warn, text: words.plain(text) } }),
            key::ADDRESS_HELP,
        ),
        Some(Feedback::Help(help)) => (None, help),
        None => (None, key::ADDRESS_HELP),
    };
    // The button that was pressed is gone after a refused save, so the notice
    // takes the focus: it is read first. The address is not refused then.
    let (notice, help, refused) = if problem.as_ref().is_some_and(NodeRefusal::is_of_the_save) {
        let notice = rsx! { div { tabindex: "-1", autofocus: true, {notice} } };
        (Some(notice), None, false)
    } else {
        (notice, Some(help), failed || problem.is_some())
    };
    let submit_button = rsx! {
        Button {
            kind: ButtonKind::Primary,
            label: if checking {
                words.plain(key::CHECKING_BUTTON)
            } else if another {
                words.plain(key::CHOOSE_ANOTHER)
            } else {
                words.plain(key::CONNECT)
            },
            busy: checking,
        }
    };
    rsx! {
        {notice}
        {children}
        form {
            id: controls.connect.form(),
            class: "stack",
            onsubmit: move |event: FormEvent| flow.submit(controls.connect, &event),
            AddressField { entry, help, refused }
            Footer {
                start: controls.back.map(|back| rsx! {
                    ActionButton {
                        form: back.form(),
                        kind: ButtonKind::Ghost,
                        label: words.plain(common::BACK),
                    }
                }),
                end: submit_button,
            }
        }
    }
}

/// The node that was reached: its name and port, its id, what the id means
/// and the one choice to use it.
#[component]
fn ReachedView(
    node: ReachedNode,
    controls: NodeControls,
    copy: Option<NodeCopy>,
    saving: bool,
) -> Element {
    let words = texts();
    // The id of the node of the account is known: there is nothing to compare.
    let (compare, reached) = match controls.asks_for {
        AsksFor::AnyNode => (node.is_to_compare(), notices::reached_text(node.origin())),
        AsksFor::TheSameNode => (false, not_publishable::ADDRESS_REACHED),
    };
    let rows = vec![Fact::new(
        words.plain(key::FACT_NAME),
        UserText::new(node.name_and_port().to_owned()),
    )];
    let see = if node.looked_up_by_name() {
        key::SEE_TEXT
    } else {
        key::SEE_TEXT_ADDRESS
    };
    rsx! {
        Chip {
            kind: ChipKind::Ok,
            label: words.plain(key::REACHED_CHIP),
            icon: Some(IconName::Check),
        }
        Facts { rows }
        if compare {
            NodeIdBox {
                id: node.id().clone(),
                place: NodeBox::Reached,
                form: Control::NodeIdCopy.form(),
                copy,
            }
            Act { control: Control::NodeIdCopy }
        } else {
            Facts {
                rows: vec![id_ends(node.id())],
            }
        }
        GateText { text: words.plain(reached) }
        if compare {
            GateText { text: words.plain(key::FIRST_TIME) }
        }
        Note {
            kind: NoteKind::Info,
            title: words.plain(key::SEE_TITLE),
            text: words.plain(see),
        }
        Footer {
            start: controls.back.map(|back| rsx! {
                ActionButton {
                    form: back.form(),
                    kind: ButtonKind::Ghost,
                    label: words.plain(common::BACK),
                }
            }),
            end: rsx! {
                ActionButton {
                    form: controls.use_node.form(),
                    kind: ButtonKind::Primary,
                    label: words.plain(key::USE_THIS),
                    busy: saving,
                }
            },
        }
        Act { control: controls.use_node }
    }
}

/// The row that names a node id by its end, to label a node that was already
/// compared.
pub(crate) fn id_ends(id: &NodeId) -> Fact {
    let words = texts();
    Fact::new(
        words.plain(key::ID_LABEL),
        UserText::new(format!(
            "{}{}",
            words.plain(key::ID_ENDS),
            id.ending(ID_LABEL_CHARACTERS)
        )),
    )
}

/// The screen in the state `state`. `copy` is the last press of its Copy
/// button.
#[component]
pub fn NodeView(state: NodeStep, #[props(default)] copy: Option<NodeCopy>) -> Element {
    let words = texts();
    let body = match &state.purpose {
        NodeFor::NewAccount => key::BODY,
        NodeFor::OpenedAccount { .. } => key::OPENED_BODY,
        NodeFor::Restore | NodeFor::RestoreElsewhere { .. } => restore::NODE_BODY,
        NodeFor::StoppedRestore => restore::STOPPED_NODE,
    };
    let reached = shows_a_node(&state.form);
    rsx! {
        GateCard { width: GateWidth::Regular,
            if state.purpose == NodeFor::NewAccount {
                StepLine { text: words.words(steps::STEP, &strings::step_line(SetupStep::Node)) }
            }
            GateTitle { text: words.plain(key::TITLE) }
            if !reached {
                GateText { text: words.plain(body) }
                if state.purpose == (NodeFor::OpenedAccount { unreadable: true }) {
                    NoticeBox { notice: UNREADABLE }
                }
            }
            NodeFormBody {
                form: state.form,
                controls: STEP_CONTROLS,
                copy,
                // Not built yet: the part "Found on your network" of the
                // design, a node found on the local network. The app does not
                // look for nodes on the local network yet.
                Unbuilt { part: strings::NODE_DISCOVERY, kind: MarkerKind::Panel }
            }
        }
        if let Some(back) = STEP_CONTROLS.back {
            Act { control: back }
        }
    }
}
