// SPDX-License-Identifier: AGPL-3.0-only
//! The restore while it runs, one that did not end, one that stopped half way,
//! and a restored account that did not open.
//!
//! A restore that did not end shows two things apart: the cause, and what is
//! left on this computer. "No account was left on this computer" stands only
//! where the folder was read and holds none. It does not say that nothing was
//! changed: a lock file or an entry of the key store can stay.

use dioxus::prelude::*;

use super::super::handlers::Control;
use super::super::{Act, NoticeBox, Unbuilt};
use crate::components::action::ActionButton;
use crate::components::button::ButtonKind;
use crate::components::gate::{Footer, GateText};
use crate::components::note::{Note, NoteKind};
use crate::components::texts::texts;
use crate::components::untrusted::Sentence;
use crate::model::first_run::Restore;
use crate::model::first_run::restore::attempt::{WayOn, may_never_end};
use crate::model::first_run::strings::{self, restore as notices};
use crate::port::first_run::{LeftBehind, NodeAddress, RestoreFault, SessionFault};
use crate::text::arguments::{Counted, Named};
use crate::text::common::words as common;
use crate::text::first_run::{finishing as finishing_key, restore as key, unlock as unlock_key};
use crate::text::{Key, NoArgs, UserText};

/// The title of the card in a state of this file. A state of the parent has the
/// title of the whole step.
pub(super) const fn title(state: &Restore) -> Key<NoArgs> {
    match state {
        Restore::Stopped { .. } => key::STOPPED_TITLE,
        Restore::Restoring | Restore::OpeningSession => key::BUSY_TITLE,
        Restore::Failed { left, .. } => match left {
            LeftBehind::Nothing => key::FAILED_TITLE,
            LeftBehind::Kept => key::KEPT_TITLE,
        },
        Restore::SessionFailed(_) => key::DONE_TITLE,
        Restore::Form(_)
        | Restore::Reading
        | Restore::Looking { .. }
        | Restore::Found { .. }
        | Restore::NoAccount { .. }
        | Restore::NodeProblem { .. }
        | Restore::NewFolder { .. } => key::TITLE,
    }
}

/// The one button of a card, with its form.
#[component]
fn OneWayOn(control: Control, label: Key<NoArgs>) -> Element {
    let words = texts();
    rsx! {
        Footer {
            end: rsx! {
                ActionButton {
                    form: control.form(),
                    kind: ButtonKind::Primary,
                    label: words.plain(label),
                }
            },
        }
        Act { control }
    }
}

/// The two ways on from a restore that may never end. "Finish the restore" stays
/// the main one: the node can have an old answer.
#[component]
fn FinishOrNewFolder() -> Element {
    let words = texts();
    rsx! {
        Footer {
            start: rsx! {
                ActionButton {
                    form: Control::RestoreNewFolder.form(),
                    kind: ButtonKind::Ghost,
                    label: words.plain(unlock_key::RESTORE),
                }
            },
            end: rsx! {
                ActionButton {
                    form: Control::RestoreFinish.form(),
                    kind: ButtonKind::Primary,
                    label: words.plain(key::FINISH),
                }
            },
        }
        Act { control: Control::RestoreNewFolder }
        Act { control: Control::RestoreFinish }
    }
}

/// An unlock found a restore that stopped half way.
#[component]
pub(super) fn Stopped() -> Element {
    let words = texts();
    rsx! {
        GateText { text: words.plain(key::STOPPED_TEXT) }
        OneWayOn { control: Control::RestoreFinish, label: key::FINISH }
    }
}

/// The restore runs. The bar has no value: nothing says how far it is.
#[component]
pub(super) fn Busy() -> Element {
    let words = texts();
    let title = words.plain(key::BUSY_TITLE);
    rsx! {
        GateText { text: words.plain(key::BUSY_TEXT) }
        progress { class: "meter", "aria-label": title }
    }
}

/// The restore began with another node: which one, as text only, and until when
/// no other can finish it.
#[component]
fn OtherNode(node: NodeAddress, hours: Counted) -> Element {
    let words = texts();
    let name = UserText::new(node.text().to_owned());
    rsx! {
        Note {
            kind: NoteKind::Warn,
            title: words.plain(key::OTHER_NODE_TITLE),
            text: words.words(key::OTHER_NODE_WAIT, &hours),
        }
        p { class: "gate-text",
            Sentence { parts: words.sentence(key::OTHER_NODE_TEXT, &Named, &[name]) }
        }
    }
}

/// The restore did not end: why, what is left, and the one way on.
#[component]
pub(super) fn Failed(fault: RestoreFault, left: LeftBehind) -> Element {
    let words = texts();
    let way_on = WayOn::after(&fault, left);
    rsx! {
        match notices::cause(&fault) {
            notices::Cause::Notice(notice) => rsx! { NoticeBox { notice } },
            notices::Cause::OtherNode { node, hours } => rsx! { OtherNode { node, hours } },
        }
        if fault == RestoreFault::Stuck {
            // Not built yet: give up a restore the node refuses for good.
            Unbuilt { part: strings::STOP_RESTORE }
        }
        match way_on {
            WayOn::Finish => rsx! {
                if !may_never_end(&fault) {
                    GateText { text: words.plain(key::KEPT_TEXT) }
                }
                if may_never_end(&fault) {
                    FinishOrNewFolder {}
                } else {
                    OneWayOn { control: Control::RestoreFinish, label: key::FINISH }
                }
            },
            WayOn::TypeAgain => rsx! {
                GateText { text: words.plain(key::NOTHING_LEFT) }
                Footer {
                    start: rsx! {
                        ActionButton {
                            form: Control::RestoreBack.form(),
                            kind: ButtonKind::Ghost,
                            label: words.plain(common::BACK),
                        }
                    },
                    end: rsx! {
                        ActionButton {
                            form: Control::RestoreTypeAgain.form(),
                            kind: ButtonKind::Primary,
                            label: words.plain(key::TYPE_AGAIN),
                        }
                    },
                }
                Act { control: Control::RestoreBack }
                Act { control: Control::RestoreTypeAgain }
            },
            // The notice says that the account in the folder was not touched.
            WayOn::Start => rsx! {
                OneWayOn { control: Control::RestoreToStart, label: finishing_key::BACK_TO_START }
            },
        }
    }
}

/// The account is restored, and it did not open.
#[component]
pub(super) fn SessionFailed(fault: SessionFault) -> Element {
    rsx! {
        NoticeBox { notice: notices::session_fault(fault) }
        OneWayOn { control: Control::RestoreTryAgain, label: common::TRY_AGAIN }
    }
}
