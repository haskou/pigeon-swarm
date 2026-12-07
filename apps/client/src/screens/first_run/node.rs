// SPDX-License-Identifier: AGPL-3.0-only
//! Choose a node: the address of the node is typed and checked. No node is
//! contacted on this screen; the first contact is the publication of the
//! account.

use dioxus::prelude::*;

use super::handlers::Control;
use super::{Act, Flow, Unbuilt, forms};
use crate::components::action::ActionButton;
use crate::components::button::{Button, ButtonKind};
use crate::components::field::{Field, FieldState};
use crate::components::gate::{Footer, GateCard, GateText, GateTitle, GateWidth, StepLine};
use crate::components::marker::MarkerKind;
use crate::model::first_run::NodeStep;
use crate::model::first_run::strings::{self, SetupStep, node as text};
use crate::port::first_run::{NodeEntry, NodeRefusal};

/// The address field of a node form: what the person typed last, and under it
/// the help, or why the typed text was refused. The typed text is untrusted;
/// it goes into the field as its value and is never markup.
#[component]
pub(crate) fn AddressField(
    entry: NodeEntry,
    problem: Option<NodeRefusal>,
    failed: bool,
) -> Element {
    let help = problem.map_or(text::ADDRESS_HELP, text::refusal);
    let state = if failed || problem.is_some() {
        FieldState::Error
    } else {
        FieldState::Ready
    };
    rsx! {
        Field {
            name: forms::NODE_ADDRESS,
            label: text::ADDRESS_LABEL,
            placeholder: text::ADDRESS_PLACEHOLDER,
            help,
            value: entry.text(),
            state,
            required: true,
        }
    }
}

/// The screen in the state `state`.
#[component]
pub fn NodeView(state: NodeStep) -> Element {
    let flow = use_context::<Flow>();
    rsx! {
        GateCard { width: GateWidth::Regular,
            StepLine { text: strings::step_line(SetupStep::Node) }
            GateTitle { text: text::TITLE }
            GateText { text: text::BODY }
            form {
                id: Control::NodeConnect.form(),
                class: "stack",
                onsubmit: move |event: FormEvent| flow.submit(Control::NodeConnect, &event),
                AddressField { entry: state.entry, problem: state.problem, failed: false }
                div { class: "markers",
                    // TODO(PS-1821): check that the node answers and takes new
                    // accounts before the account is made.
                    Unbuilt { part: strings::NODE_REACH_CHECK }
                    // TODO(PS-1813): save the node address; it is kept for this
                    // run of the program only.
                    Unbuilt { part: strings::NODE_SAVED }
                }
                // TODO(PS-1837): the part "Found on your network" of the
                // design, a node found on the local network. No card yet.
                Unbuilt { part: strings::NODE_DISCOVERY, kind: MarkerKind::Panel }
                Footer {
                    start: rsx! {
                        ActionButton {
                            form: Control::NodeBack.form(),
                            kind: ButtonKind::Ghost,
                            label: strings::BACK,
                        }
                    },
                    end: rsx! {
                        Button { kind: ButtonKind::Primary, label: text::CONNECT }
                    },
                }
            }
        }
        Act { control: Control::NodeBack }
    }
}
