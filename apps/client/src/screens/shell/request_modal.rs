// SPDX-License-Identifier: AGPL-3.0-only
//! The confirmations of the message requests: accept one, delete one, delete
//! all.
//!
//! - Nothing is accepted and nothing is deleted before the second button.
//!   "Cancel" comes first and has the focus; Escape, the backdrop and the cross
//!   cancel too, and none of them stops a call that runs. The app can be
//!   locked from the dialog then.
//! - The name the sender chose is in no title, button or sentence. A question
//!   about one request shows it in a box of its own, with the account number and
//!   how far it was compared; "Delete all" names nobody.
//! - A refusal stays on the confirmation with its reason. The button is off
//!   when trying again cannot help.

use dioxus::prelude::*;

use super::handlers::ShellControl;
use super::parts::{LockWhile, WHO_ID};
use super::requests::SenderWho;
use super::{Desk, Fixed};
use crate::components::action::ActionButton;
use crate::components::button::ButtonKind;
use crate::components::dialog::{Backdrop, Dialog};
use crate::components::doing::{Doing, Work};
use crate::components::texts::texts;
use crate::model::first_run::strings::Notice;
use crate::model::shell::RequestAsk;
use crate::model::shell::requests::ask::may_delete;
use crate::model::shell::requests::may_accept;
use crate::model::shell::strings::NAMES_NOTE;
use crate::model::shell::strings::requests::{accept_body, accept_fault, counted, delete_fault};
use crate::port::chat::RequestLine;
use crate::screens::first_run::NoticeBox;
use crate::text::Message;
use crate::text::requests::{accept, delete, list, request};
use crate::text::shell::nodes;

/// The dialog in its state `ask`. `count` is how many requests the list holds
/// now: the title of "Delete all" says it.
#[component]
pub fn RequestModal(ask: RequestAsk, count: usize) -> Element {
    match ask {
        RequestAsk::Accept { line, fault } => {
            let press = Press::offered(may_accept(line.trust, fault));
            accept_box(line, fault.map(accept_fault), press)
        }
        RequestAsk::Accepting { line, .. } => accept_box(line, None, Press::Runs),
        RequestAsk::Delete { line, fault } => delete_box(
            line,
            fault.map(delete_fault),
            Press::offered(may_delete(fault)),
        ),
        RequestAsk::Deleting { line, .. } => delete_box(line, None, Press::Runs),
        RequestAsk::DeleteAll { fault } => delete_all_box(
            count,
            fault.map(delete_fault),
            Press::offered(may_delete(fault)),
        ),
        RequestAsk::DeletingAll { count, .. } => delete_all_box(count, None, Press::Runs),
    }
}

/// Where the second button of a question is. Its number is the step of the
/// dialog: a control goes off, comes or goes at each change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Press {
    /// It can be pressed.
    Offered = 0,
    /// It is off: another try cannot help.
    Off = 1,
    /// Its call runs: it is off, and the dialog cannot be closed.
    Runs = 2,
}

impl Press {
    /// The button while no call runs, off unless `may` it be pressed.
    const fn offered(may: bool) -> Self {
        if may { Self::Offered } else { Self::Off }
    }
}

/// "Accept this request?". Each question is drawn at one place, before and
/// while its call runs, so the dialog stays the same and its title takes the
/// focus from the button that goes off.
fn accept_box(line: RequestLine, notice: Option<Notice>, press: Press) -> Element {
    let words = texts();
    rsx! {
        Ask {
            title: words.plain(accept::TITLE),
            body: words.plain(accept_body(line.trust)),
            who: line,
            confirm: words.plain(accept::CONFIRM),
            kind: ButtonKind::Primary,
            work: Work::AcceptingRequest,
            notice,
            press,
        }
    }
}

/// "Delete this request?".
fn delete_box(line: RequestLine, notice: Option<Notice>, press: Press) -> Element {
    let words = texts();
    rsx! {
        Ask {
            title: words.plain(delete::TITLE),
            body: words.plain(delete::BODY),
            who: line,
            confirm: words.plain(request::DELETE),
            kind: ButtonKind::Danger,
            notice,
            press,
        }
    }
}

/// "Delete all {count} requests?".
fn delete_all_box(count: usize, notice: Option<Notice>, press: Press) -> Element {
    let words = texts();
    rsx! {
        Ask {
            title: words.words(delete::ALL_TITLE, &counted(count)),
            body: words.words(delete::ALL_BODY, &counted(count)),
            confirm: words.plain(list::DELETE_ALL),
            kind: ButtonKind::Danger,
            notice,
            press,
        }
    }
}

/// A question with "Cancel" and the button `confirm`, which is off while the
/// call runs and when another try cannot help. `who` is the request it is about,
/// when it is about one. With a `work` it has the status region of the page,
/// which says that work while the call runs.
#[component]
fn Ask(
    title: Message,
    body: Message,
    who: Option<RequestLine>,
    confirm: Message,
    kind: ButtonKind,
    #[props(default)] work: Option<Work>,
    notice: Option<Notice>,
    press: Press,
) -> Element {
    let desk = use_context::<Desk>();
    let cancel = ShellControl::RequestCancel.form().unwrap_or_default();
    rsx! {
        Dialog {
            title,
            backdrop: Backdrop::SeeThrough,
            dismiss: cancel,
            on_escape: move |()| desk.press(ShellControl::RequestCancel),
            step: press as u8,
            about: who.as_ref().map(|_| WHO_ID),
            actions: rsx! {
                LockWhile { waiting: press == Press::Runs }
                ActionButton {
                    form: cancel,
                    kind: ButtonKind::Neutral,
                    label: texts().plain(nodes::CANCEL),
                    autofocus: true,
                }
                ActionButton {
                    form: ShellControl::RequestConfirm.form().unwrap_or_default(),
                    kind,
                    label: confirm,
                    busy: press != Press::Offered,
                }
            },
            p { "{body}" }
            if let Some(line) = who {
                SenderWho { line }
                NoticeBox { notice: NAMES_NOTE }
            }
            if let Some(notice) = notice {
                NoticeBox { notice }
            }
            if let Some(work) = work {
                Doing { now: (press == Press::Runs).then_some(work) }
            }
        }
        Fixed { control: ShellControl::RequestCancel }
        Fixed { control: ShellControl::RequestConfirm }
    }
}
