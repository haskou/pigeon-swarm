// SPDX-License-Identifier: AGPL-3.0-only
//! Finishing: the profile is made, the account is published on the node and
//! opened.
//!
//! While the backend works the screen has no control. A creation that failed
//! used up the seed, so its way on is a new seed, where a new seed can help;
//! where none can, the setup has ended and the way on is back to the start. A
//! publication that failed before anything was signed asks for the node address
//! again, with no way back: the account exists on this device, and it can be
//! finished only while the app stays open, which the screen says.
//!
//! An account that its node did not confirm has a screen of its own, the same
//! after a failed publication and after an unlock: it names the node, says
//! what happened when that is known, and sends the kept records again on a
//! press. Where no second send can succeed it offers none. An account that was
//! never signed says so and offers nothing to send.

use dioxus::prelude::*;

use super::handlers::Control;
use super::node::{NodeFormBody, OTHER_ADDRESS_CONTROLS, RETRY_CONTROLS, shows_a_node};
use super::protect::LowerTierDialog;
use super::{Act, NoticeBox, Unbuilt};
use crate::components::action::ActionButton;
use crate::components::button::ButtonKind;
use crate::components::dialog::Opener;
use crate::components::facts::{Fact, Facts};
use crate::components::gate::{Footer, GateCard, GateText, GateTitle, GateWidth, StepLine};
use crate::components::marker::MarkerKind;
use crate::components::note::{Note, NoteKind};
use crate::components::seed_line::SeedLine;
use crate::components::texts::texts;
use crate::model::first_run::finishing::{can_start_again, offers_lower_tier};
use crate::model::first_run::strings::{self, SetupStep, finishing as notices};
use crate::model::first_run::{Finishing, NodeForm};
use crate::model::node_copy::NodeCopy;
use crate::port::first_run::{CreateFault, NodeAddress, PublishFault, SessionFault, Unsendable};
use crate::screens::notices::NoticeControl;
use crate::text::UserText;
use crate::text::common::words as common;
use crate::text::first_run::{
    check, finishing as key, node, not_finished, not_publishable, protect, ready, steps, unlock,
};
use crate::text::notices::seed;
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
        GateCard { width: GateWidth::Regular, inert: dialog,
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
                    Opener {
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

/// The account was not published: why, and the node form again. No step line
/// and no way back.
#[component]
fn NodeFault(fault: PublishFault, form: NodeForm, copy: Option<NodeCopy>) -> Element {
    let words = texts();
    let reached = shows_a_node(&form);
    // A node that takes no new accounts is not a failure of the address: the
    // field is drawn as it was, and the button asks for another node.
    let closed = fault == PublishFault::RegistrationClosed;
    rsx! {
        GateCard { width: GateWidth::Regular,
            GateTitle { text: words.plain(node::TITLE) }
            if !reached {
                GateText { text: words.plain(node::BODY) }
                NoticeBox { notice: notices::publish_fault(fault) }
            }
            NoticeBox { notice: notices::KEEP_OPEN }
            NodeFormBody {
                form,
                controls: RETRY_CONTROLS,
                copy,
                failed: !closed,
                another: closed,
            }
        }
    }
}

/// The id of the marker of "Close Pigeon Swarm".
const CLOSE_MARKER: &str = "marker-finishing-close";

/// The node the kept records are signed for, as a row of facts. The address is
/// a value and never part of a sentence.
#[component]
fn SignedFor(node: NodeAddress) -> Element {
    let words = texts();
    rsx! {
        Facts {
            rows: vec![Fact::new(
                words.plain(ready::NODE),
                UserText::new(node.text().to_owned()),
            )],
        }
    }
}

/// "Close Pigeon Swarm", with the marker that says it is not built yet.
#[component]
fn CloseApp(kind: ButtonKind) -> Element {
    let words = texts();
    rsx! {
        ActionButton {
            form: Control::FinishingClose.form(),
            kind,
            label: words.plain(unlock::CLOSE_APP_LABEL),
            marker: Some(CLOSE_MARKER),
        }
        // Not built yet: close the app from this screen.
        Unbuilt { part: notices::CLOSE_APP, anchor: CLOSE_MARKER }
        Act { control: Control::FinishingClose }
    }
}

/// The first records are signed and the node did not confirm them: the node,
/// what happened when that is known, and the two ways to send them again. They
/// are sent on the press only.
#[component]
fn NotConfirmed(fault: Option<PublishFault>, node: NodeAddress) -> Element {
    let words = texts();
    rsx! {
        GateCard { width: GateWidth::Regular,
            GateTitle { text: words.plain(not_publishable::TITLE) }
            GateText { text: words.plain(not_publishable::BODY) }
            SignedFor { node }
            if let Some(fault) = fault {
                NoticeBox { notice: notices::not_confirmed_fault(fault) }
            }
            NoticeBox { notice: notices::KEEP_THE_SEED }
            GateText { text: words.plain(not_publishable::LATER_TEXT) }
            Footer {
                start: rsx! {
                    CloseApp { kind: ButtonKind::Ghost }
                },
                end: rsx! {
                    ActionButton {
                        form: Control::FinishingOtherAddress.form(),
                        kind: ButtonKind::Neutral,
                        label: words.plain(not_publishable::OTHER_ADDRESS),
                    }
                    ActionButton {
                        form: Control::FinishingSendAgain.form(),
                        kind: ButtonKind::Primary,
                        label: words.plain(not_publishable::TRY_AGAIN),
                    }
                },
            }
        }
        Act { control: Control::FinishingOtherAddress }
        Act { control: Control::FinishingSendAgain }
    }
}

/// The form for another address of the node of the account.
#[component]
fn OtherAddress(form: NodeForm) -> Element {
    let words = texts();
    let reached = shows_a_node(&form);
    rsx! {
        GateCard { width: GateWidth::Regular,
            GateTitle { text: words.plain(not_publishable::OTHER_ADDRESS) }
            if !reached {
                GateText { text: words.plain(not_publishable::ADDRESS_BODY) }
            }
            NodeFormBody { form, controls: OTHER_ADDRESS_CONTROLS }
        }
        Act { control: Control::FinishingAddressBack }
    }
}

/// The screen while the kept records are sent again and the account is opened
/// after it: what it does, no control and no step of the setup.
#[component]
fn SendingAgain(sentence: Key<NoArgs>) -> Element {
    let words = texts();
    rsx! {
        GateCard { width: GateWidth::Regular,
            GateTitle { text: words.plain(not_publishable::SENDING_TITLE) }
            GateText { text: words.plain(sentence) }
        }
    }
}

/// The kept records can never be sent from this device again: why, and no way
/// to send them. The screen of a removed device also says what it means when
/// the person did not remove it.
#[component]
fn CannotBeSent(why: Unsendable, node: NodeAddress) -> Element {
    let words = texts();
    let notice = notices::unsendable(why);
    rsx! {
        GateCard { width: GateWidth::Regular,
            GateTitle { text: words.plain(not_publishable::TITLE) }
            SignedFor { node }
            Note {
                kind: NoteKind::Danger,
                title: words.plain(notice.title),
                text: words.plain(notice.text),
            }
            if why == Unsendable::DeviceRemoved {
                SeedLine {
                    text: words.plain(seed::LINE),
                    link: words.plain(seed::HELP_LINK),
                    form: NoticeControl::Guide.form(),
                }
            }
            NoticeBox { notice: notices::KEEP_THE_SEED }
            Footer {
                end: rsx! {
                    CloseApp { kind: ButtonKind::Neutral }
                },
            }
        }
    }
}

/// An account that was never signed, as far as this device knows: what to keep
/// and what to do now. Nothing here can be sent.
#[component]
fn NeverSigned() -> Element {
    let words = texts();
    rsx! {
        GateCard { width: GateWidth::Regular,
            GateTitle { text: words.plain(not_finished::TITLE) }
            GateText { text: words.plain(not_finished::TEXT) }
            GateText { text: words.plain(not_finished::SEED_TEXT) }
            GateText { text: words.plain(not_finished::BACKUP_TEXT) }
            GateText { text: words.plain(not_finished::FOLDER_TEXT) }
            Footer {
                end: rsx! {
                    CloseApp { kind: ButtonKind::Neutral }
                },
            }
        }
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

/// The screen in the state `state`. `copy` is the last press of the Copy button
/// beside the ID of a node that was reached.
#[component]
pub fn FinishingView(state: Finishing, #[props(default)] copy: Option<NodeCopy>) -> Element {
    match state {
        Finishing::Creating => rsx! { Working { sentence: key::CREATING } },
        Finishing::Publishing => rsx! { Working { sentence: key::PUBLISHING } },
        Finishing::Opening => rsx! { Working { sentence: key::OPENING } },
        Finishing::CreateFailed { fault, dialog } => rsx! { CreateFailed { fault, dialog } },
        Finishing::NodeFault { fault, form } => rsx! {
            NodeFault { fault, form, copy }
        },
        Finishing::NotConfirmed {
            fault,
            node,
            form: None,
        } => rsx! { NotConfirmed { fault, node } },
        Finishing::NotConfirmed {
            form: Some(form), ..
        } => rsx! { OtherAddress { form } },
        Finishing::SendingAgain { .. } => rsx! { SendingAgain { sentence: key::PUBLISHING } },
        Finishing::OpeningSent => rsx! { SendingAgain { sentence: key::OPENING } },
        Finishing::Unsendable { why, node } => rsx! { CannotBeSent { why, node } },
        Finishing::NeverSigned => rsx! { NeverSigned {} },
        Finishing::OpenFailed(fault) => rsx! { OpenFailed { fault } },
    }
}
