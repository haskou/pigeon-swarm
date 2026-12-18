// SPDX-License-Identifier: AGPL-3.0-only
//! Finishing: the profile is made, the account is published on the node and
//! opened.
//!
//! While the backend works the screen has no control. A creation that failed
//! used up the seed, so its way on is a new seed, where a new seed can help;
//! where none can, the setup has ended and the way on is back to the start. A
//! publication that failed before anything was signed asks for the node address
//! again, with no way back: the account exists on this device. One that failed
//! after the first records were signed offers no publish action, because none
//! can succeed: the screen says what happened and ends the setup.

use dioxus::prelude::*;

use super::handlers::Control;
use super::node::AddressField;
use super::protect::LowerTierDialog;
use super::{Act, Flow, NoticeBox, Unbuilt};
use crate::components::action::ActionButton;
use crate::components::button::{Button, ButtonKind};
use crate::components::gate::{Footer, GateCard, GateText, GateTitle, GateWidth, StepLine};
use crate::components::marker::MarkerKind;
use crate::components::texts::texts;
use crate::model::first_run::Finishing;
use crate::model::first_run::finishing::{can_start_again, offers_lower_tier};
use crate::model::first_run::strings::{self, SetupStep, finishing as notices};
use crate::port::first_run::{CreateFault, NodeEntry, NodeRefusal, PublishFault, SessionFault};
use crate::text::common::words as common;
use crate::text::first_run::{
    check, finishing as key, node, not_publishable, protect, steps, unlock,
};
use crate::text::{Key, NoArgs};

/// The screen while the backend works: what it does, and no control.
#[component]
fn Working(sentence: Key<NoArgs>) -> Element {
    let words = texts();
    rsx! {
        GateCard { width: GateWidth::Regular,
            StepLine { text: words.words(steps::STEP, &strings::step_line(SetupStep::Check)) }
            GateTitle { text: words.plain(key::TITLE) }
            GateText { text: words.plain(sentence) }
        }
    }
}

/// The profile was not made: why, that the seed is used up, and the ways on.
/// Every fault has one: a new seed, or the start of the flow.
#[component]
fn CreateFailed(fault: CreateFault, dialog: bool) -> Element {
    let words = texts();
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
            key::BACK_TO_START,
        )
    };
    rsx! {
        GateCard { width: GateWidth::Regular,
            StepLine { text: words.words(steps::STEP, &strings::step_line(SetupStep::Check)) }
            GateTitle { text: words.plain(key::TITLE) }
            NoticeBox { notice: notices::create_fault(fault) }
            NoticeBox { notice: notices::SEED_USED_UP }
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
                        label: words.plain(protect::USE_PASSWORD_ONLY_INSTEAD),
                    }
                }),
                end: rsx! {
                    ActionButton { form: way_on.form(), kind: way_on_kind, label: words.plain(way_on_label) }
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
    let words = texts();
    rsx! {
        GateCard { width: GateWidth::Regular,
            GateTitle { text: words.plain(node::TITLE) }
            GateText { text: words.plain(node::BODY) }
            NoticeBox { notice: notices::publish_fault(fault) }
            form {
                id: Control::FinishingNodeConnect.form(),
                class: "stack",
                onsubmit: move |event: FormEvent| flow.submit(Control::FinishingNodeConnect, &event),
                AddressField { entry, problem, failed: true }
                Footer {
                    end: rsx! {
                        Button { kind: ButtonKind::Primary, label: words.plain(node::CONNECT) }
                    },
                }
            }
        }
    }
}

/// The id of the marker of "Close Pigeon Swarm".
const CLOSE_MARKER: &str = "marker-finishing-close";

/// The first records are signed and the node did not confirm them: what
/// happened, that nothing was deleted, and that the recovery seed is to be
/// kept. No address field, no "Connect", no "Try again" and no way back to the
/// start: none of them can succeed.
#[component]
fn NotPublishable(fault: PublishFault) -> Element {
    let words = texts();
    rsx! {
        GateCard { width: GateWidth::Regular,
            GateTitle { text: words.plain(not_publishable::TITLE) }
            GateText { text: words.plain(not_publishable::BODY) }
            NoticeBox { notice: notices::not_publishable_fault(fault) }
            NoticeBox { notice: notices::KEEP_THE_SEED }
            Footer {
                // Not built yet: close the app from this screen.
                start: rsx! {
                    Unbuilt { part: notices::CLOSE_APP, anchor: CLOSE_MARKER }
                },
                end: rsx! {
                    ActionButton {
                        form: Control::FinishingClose.form(),
                        kind: ButtonKind::Neutral,
                        label: words.plain(unlock::CLOSE_APP_LABEL),
                        marker: Some(CLOSE_MARKER),
                    }
                },
            }
        }
        Act { control: Control::FinishingClose }
    }
}

/// The account was published and not opened: why, and "Try again".
#[component]
fn OpenFailed(fault: SessionFault) -> Element {
    let words = texts();
    rsx! {
        GateCard { width: GateWidth::Regular,
            StepLine { text: words.words(steps::STEP, &strings::step_line(SetupStep::Check)) }
            GateTitle { text: words.plain(key::TITLE) }
            NoticeBox { notice: notices::session_fault(fault) }
            Footer {
                end: rsx! {
                    ActionButton {
                        form: Control::FinishingRetry.form(),
                        kind: ButtonKind::Primary,
                        label: words.plain(common::TRY_AGAIN),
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
        Finishing::Creating => rsx! { Working { sentence: key::CREATING } },
        Finishing::Publishing => rsx! { Working { sentence: key::PUBLISHING } },
        Finishing::Opening => rsx! { Working { sentence: key::OPENING } },
        Finishing::CreateFailed { fault, dialog } => rsx! { CreateFailed { fault, dialog } },
        Finishing::NodeFault {
            fault,
            entry,
            problem,
        } => rsx! {
            NodeFault { fault, entry, problem }
        },
        Finishing::NotPublishable { fault } => rsx! { NotPublishable { fault } },
        Finishing::OpenFailed(fault) => rsx! { OpenFailed { fault } },
    }
}
