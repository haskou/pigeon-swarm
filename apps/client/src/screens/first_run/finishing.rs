// SPDX-License-Identifier: AGPL-3.0-only
//! Finishing: the profile is made, the account is published on the node and
//! opened. The design draws no frame for this stage.
//!
//! While the backend works the screen has no control. A creation that failed
//! used up the seed, so its way on is a new seed, where a new seed can help;
//! where none can, the setup has ended and the way on is back to the start. A
//! publication that failed asks for the node address again, with no way back:
//! the account exists on this device.

use dioxus::prelude::*;

use super::handlers::Control;
use super::node::AddressField;
use super::protect::LowerTierDialog;
use super::{Act, Flow, NoticeBox, Unbuilt};
use crate::components::action::ActionButton;
use crate::components::button::{Button, ButtonKind};
use crate::components::gate::{Footer, GateCard, GateText, GateTitle, GateWidth, StepLine};
use crate::components::marker::MarkerKind;
use crate::model::first_run::Finishing;
use crate::model::first_run::finishing::{can_start_again, offers_lower_tier};
use crate::model::first_run::strings::{self, SetupStep, check, finishing as text, node, protect};
use crate::port::first_run::{CreateFault, NodeEntry, NodeRefusal, PublishFault, SessionFault};

/// The screen while the backend works: what it does, and no control.
#[component]
fn Working(sentence: &'static str) -> Element {
    rsx! {
        GateCard { width: GateWidth::Regular,
            StepLine { text: strings::step_line(SetupStep::Check) }
            GateTitle { text: text::TITLE }
            GateText { text: sentence }
        }
    }
}

/// The profile was not made: why, that the seed is used up, and the ways on.
/// Every fault has one: a new seed, or the start of the flow.
#[component]
fn CreateFailed(fault: CreateFault, dialog: bool) -> Element {
    let again = can_start_again(fault);
    let lower = offers_lower_tier(fault);
    let (way_on, way_on_kind, way_on_label) = if again {
        (
            Control::FinishingNewSeed,
            ButtonKind::Primary,
            check::SHOW_A_NEW_SEED,
        )
    } else {
        (
            Control::FinishingBackToStart,
            ButtonKind::Neutral,
            text::BACK_TO_START,
        )
    };
    rsx! {
        GateCard { width: GateWidth::Regular,
            StepLine { text: strings::step_line(SetupStep::Check) }
            GateTitle { text: text::TITLE }
            NoticeBox { notice: text::create_fault(fault) }
            NoticeBox { notice: text::SEED_USED_UP }
            if fault == CreateFault::Unclassified {
                // Not built yet: say when there is not enough memory, and offer
                // the second try with less of it.
                Unbuilt { part: strings::MEMORY_MESSAGE, kind: MarkerKind::Panel }
            }
            Footer {
                start: lower.then(|| rsx! {
                    ActionButton {
                        form: Control::FinishingLowerAsk.form(),
                        kind: ButtonKind::Ghost,
                        label: protect::USE_PASSWORD_ONLY_INSTEAD,
                    }
                }),
                end: rsx! {
                    ActionButton { form: way_on.form(), kind: way_on_kind, label: way_on_label }
                },
            }
        }
        Act { control: way_on }
        if lower {
            Act { control: Control::FinishingLowerAsk }
        }
        if dialog {
            LowerTierDialog {
                cancel: Control::FinishingLowerCancel,
                confirm: Control::FinishingLowerConfirm,
            }
        }
    }
}

/// The account was not published: why, and the address field again. No step
/// line and no way back.
#[component]
fn NodeFault(fault: PublishFault, entry: NodeEntry, problem: Option<NodeRefusal>) -> Element {
    let flow = use_context::<Flow>();
    rsx! {
        GateCard { width: GateWidth::Regular,
            GateTitle { text: node::TITLE }
            GateText { text: node::BODY }
            NoticeBox { notice: text::publish_fault(fault) }
            form {
                id: Control::FinishingNodeConnect.form(),
                class: "stack",
                onsubmit: move |event: FormEvent| flow.submit(Control::FinishingNodeConnect, &event),
                AddressField { entry, problem, failed: true }
                Footer {
                    end: rsx! {
                        Button { kind: ButtonKind::Primary, label: node::CONNECT }
                    },
                }
            }
        }
    }
}

/// The account was published and not opened: why, and "Try again".
#[component]
fn OpenFailed(fault: SessionFault) -> Element {
    rsx! {
        GateCard { width: GateWidth::Regular,
            StepLine { text: strings::step_line(SetupStep::Check) }
            GateTitle { text: text::TITLE }
            NoticeBox { notice: text::session_fault(fault) }
            Footer {
                end: rsx! {
                    ActionButton {
                        form: Control::FinishingRetry.form(),
                        kind: ButtonKind::Primary,
                        label: strings::TRY_AGAIN,
                    }
                },
            }
        }
        Act { control: Control::FinishingRetry }
    }
}

/// The screen in the state `state`.
#[component]
pub fn FinishingView(state: Finishing) -> Element {
    match state {
        Finishing::Creating => rsx! { Working { sentence: text::CREATING } },
        Finishing::Publishing => rsx! { Working { sentence: text::PUBLISHING } },
        Finishing::Opening => rsx! { Working { sentence: text::OPENING } },
        Finishing::CreateFailed { fault, dialog } => rsx! { CreateFailed { fault, dialog } },
        Finishing::NodeFault {
            fault,
            entry,
            problem,
        } => rsx! {
            NodeFault { fault, entry, problem }
        },
        Finishing::OpenFailed(fault) => rsx! { OpenFailed { fault } },
    }
}
