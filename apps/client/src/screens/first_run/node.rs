// SPDX-License-Identifier: AGPL-3.0-only
//! Choose a node: the address of the node is typed and checked. No node is
//! contacted on this screen; the first contact is the publication of the
//! account.
//!
//! After an unlock the same screen asks for the node of the opened account:
//! the same field, check, refusal and buttons. Only the head differs: no line
//! of the setup steps, and a sentence that says the account is open.

use dioxus::prelude::*;

use super::handlers::Control;
use super::{Act, Flow, Unbuilt, forms};
use crate::components::action::ActionButton;
use crate::components::button::{Button, ButtonKind};
use crate::components::field::{Field, FieldState};
use crate::components::gate::{Footer, GateCard, GateText, GateTitle, GateWidth, StepLine};
use crate::components::marker::MarkerKind;
use crate::components::texts::texts;
use crate::model::first_run::strings::{self, SetupStep, node as notices};
use crate::model::first_run::{NodeFor, NodeStep};
use crate::port::first_run::{NodeEntry, NodeRefusal};
use crate::text::UserText;
use crate::text::common::words as common;
use crate::text::first_run::{node as key, steps};

/// The address field of a node form: what the person typed last, and under it
/// the help, or why the typed text was refused. The typed text is untrusted;
/// it goes into the field as its value and is never markup.
#[component]
pub(crate) fn AddressField(
    entry: NodeEntry,
    problem: Option<NodeRefusal>,
    failed: bool,
) -> Element {
    let words = texts();
    let help = words.plain(problem.map_or(key::ADDRESS_HELP, notices::refusal));
    let state = if failed || problem.is_some() {
        FieldState::Error
    } else {
        FieldState::Ready
    };
    rsx! {
        Field {
            name: forms::NODE_ADDRESS,
            label: words.plain(key::ADDRESS_LABEL),
            placeholder: words.plain(key::ADDRESS_PLACEHOLDER),
            help,
            value: UserText::new(entry.text().to_owned()),
            state,
            required: true,
        }
    }
}

/// The screen in the state `state`.
#[component]
pub fn NodeView(state: NodeStep) -> Element {
    let flow = use_context::<Flow>();
    let words = texts();
    let (body, reach, saved) = match state.purpose {
        NodeFor::NewAccount => (key::BODY, strings::NODE_REACH_CHECK, strings::NODE_SAVED),
        NodeFor::OpenedAccount => (
            key::OPENED_BODY,
            strings::NODE_REACH_CHECK_OPENED,
            strings::NODE_SAVED_OPENED,
        ),
    };
    rsx! {
        GateCard { width: GateWidth::Regular,
            if state.purpose == NodeFor::NewAccount {
                StepLine { text: words.words(steps::STEP, &strings::step_line(SetupStep::Node)) }
            }
            GateTitle { text: words.plain(key::TITLE) }
            GateText { text: words.plain(body) }
            form {
                id: Control::NodeConnect.form(),
                class: "stack",
                onsubmit: move |event: FormEvent| flow.submit(Control::NodeConnect, &event),
                AddressField { entry: state.entry, problem: state.problem, failed: false }
                div { class: "markers",
                    // Not built yet: check that the node answers (and, for a
                    // new account, takes new accounts) before it is used.
                    Unbuilt { part: reach }
                    // Not built yet: save the node address. A new account keeps
                    // it for this run of the program only; an opened account
                    // loses it on Back.
                    Unbuilt { part: saved }
                }
                // Not built yet: the part "Found on your network" of the
                // design, a node found on the local network. The app does not look for
                // nodes on the local network yet.
                Unbuilt { part: strings::NODE_DISCOVERY, kind: MarkerKind::Panel }
                Footer {
                    start: rsx! {
                        ActionButton {
                            form: Control::NodeBack.form(),
                            kind: ButtonKind::Ghost,
                            label: words.plain(common::BACK),
                        }
                    },
                    end: rsx! {
                        Button { kind: ButtonKind::Primary, label: words.plain(key::CONNECT) }
                    },
                }
            }
        }
        Act { control: Control::NodeBack }
    }
}
