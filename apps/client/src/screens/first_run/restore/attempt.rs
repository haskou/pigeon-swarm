// SPDX-License-Identifier: AGPL-3.0-only
//! The restore while it runs, one that did not end, one that stopped half way,
//! and a restored account that did not open.
//!
//! A restore that did not end shows two things apart: the cause, and what is
//! left on this computer. "No account was left on this computer" stands only
//! where the folder was read and holds none. It does not say that nothing was
//! changed: a lock file or an entry of the key store can stay.

use dioxus::prelude::*;

use super::super::Act;
use super::super::handlers::Control;
use crate::components::action::ActionButton;
use crate::components::button::ButtonKind;
use crate::components::gate::{Footer, GateText};
use crate::components::note::{Note, NoteKind, NoticeBox};
use crate::components::offer::OfferRow;
use crate::components::texts::texts;
use crate::components::untrusted::Sentence;
use crate::model::first_run::restore::attempt::{WayOn, may_never_end, offers_to_give_up};
use crate::model::first_run::strings::restore as notices;
use crate::model::first_run::{Restore, Setup};
use crate::port::first_run::{NodeAddress, RestoreFault, RestoreLeft, SessionFault};
use crate::text::arguments::{Counted, Named};
use crate::text::common::words as common;
use crate::text::first_run::{
    finishing as finishing_key, node as node_key, restore as key, unlock as unlock_key,
};
use crate::text::{Key, NoArgs, UserText};

/// The title of the card in a state of this file. A state of the parent has the
/// title of the whole step.
pub(super) const fn title(state: &Restore) -> Key<NoArgs> {
    match state {
        Restore::Stopped { .. } => key::STOPPED_TITLE,
        Restore::Restoring | Restore::OpeningSession => key::BUSY_TITLE,
        Restore::Failed { left, .. } => match left {
            RestoreLeft::Nothing => key::FAILED_TITLE,
            RestoreLeft::Kept => key::KEPT_TITLE,
        },
        Restore::SessionFailed(_) => key::DONE_TITLE,
        Restore::Form(_)
        | Restore::Reading
        | Restore::Looking { .. }
        | Restore::Found { .. }
        | Restore::NoAccount { .. }
        | Restore::NodeProblem { .. }
        | Restore::GiveUp(_)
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

/// The ways on from a restore that may never end: a new folder, and `main` where
/// one more try can help. "Finish the restore" stays that one while the node can
/// have an old answer.
#[component]
fn NewFolderOr(main: Option<(Control, Key<NoArgs>)>) -> Element {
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
            end: main.map(|(control, label)| rsx! {
                ActionButton {
                    form: control.form(),
                    kind: ButtonKind::Primary,
                    label: words.plain(label),
                }
            }),
        }
        Act { control: Control::RestoreNewFolder }
        if let Some((control, _)) = main {
            Act { control }
        }
    }
}

/// The row that offers to delete a restore that can never be finished. Its button
/// deletes nothing: the seed comes next, and then a question.
#[component]
fn GiveUpOffer() -> Element {
    let words = texts();
    rsx! {
        OfferRow { title: words.plain(key::GIVE_UP_TITLE), text: words.plain(key::GIVE_UP_TEXT),
            ActionButton {
                form: Control::RestoreGiveUp.form(),
                kind: ButtonKind::Neutral,
                label: words.plain(key::GIVE_UP_ACTION),
            }
            Act { control: Control::RestoreGiveUp }
        }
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

/// The restore did not end: why, what is left, and the ways on. `setup` says
/// whether the person was about to give it up.
#[component]
pub(super) fn Failed(fault: RestoreFault, left: RestoreLeft, setup: Setup) -> Element {
    let words = texts();
    let offered = offers_to_give_up(&fault, left, setup).is_some();
    let endless = may_never_end(&fault) || offered;
    let finish = (Control::RestoreFinish, key::FINISH);
    rsx! {
        match notices::cause(&fault) {
            notices::Cause::Notice(notice) => rsx! { NoticeBox { notice } },
            notices::Cause::OtherNode { node, hours } => rsx! { OtherNode { node, hours } },
        }
        match WayOn::after(&fault, left) {
            WayOn::Finish if endless => rsx! { NewFolderOr { main: finish } },
            WayOn::Finish => rsx! {
                GateText { text: words.plain(key::KEPT_TEXT) }
                OneWayOn { control: finish.0, label: finish.1 }
            },
            WayOn::AnotherNode => rsx! {
                NewFolderOr { main: (Control::RestoreAnotherNode, node_key::CHOOSE_ANOTHER) }
            },
            WayOn::GiveUp => rsx! { NewFolderOr { main: None } },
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
        if offered {
            GiveUpOffer {}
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
