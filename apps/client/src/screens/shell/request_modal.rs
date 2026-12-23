// SPDX-License-Identifier: AGPL-3.0-only
//! The confirmations of the message requests: accept one, delete one, delete
//! all.
//!
//! - Nothing is accepted and nothing is deleted before the second button.
//!   "Cancel" comes first and has the focus; Escape, the backdrop and the cross
//!   cancel too, and none of them stops a call that runs. The app can be
//!   locked from the dialog then.
//! - No dialog holds the name the sender chose: it is on the page behind.
//! - A refusal stays on the confirmation with its reason. The button is off
//!   when trying again cannot help.

use dioxus::prelude::*;

use super::handlers::ShellControl;
use super::parts::LockWhile;
use super::{Desk, Fixed};
use crate::components::action::ActionButton;
use crate::components::button::ButtonKind;
use crate::components::dialog::{Backdrop, Dialog};
use crate::components::texts::texts;
use crate::model::first_run::strings::Notice;
use crate::model::shell::RequestAsk;
use crate::model::shell::requests::ask::may_delete;
use crate::model::shell::requests::may_accept;
use crate::model::shell::strings::requests::{accept_body, accept_fault, counted, delete_fault};
use crate::port::chat::RequestTrust;
use crate::screens::first_run::NoticeBox;
use crate::text::Message;
use crate::text::requests::{accept, delete, list, request};
use crate::text::shell::nodes;

/// The dialog in its state `ask`. `count` is how many requests the list holds
/// now: the title of "Delete all" says it.
#[component]
pub fn RequestModal(ask: RequestAsk, count: usize) -> Element {
    match ask {
        RequestAsk::Accept { line, fault } => accept_box(
            line.trust,
            fault.map(accept_fault),
            Press::offered(may_accept(line.trust, fault)),
        ),
        RequestAsk::Accepting { line, .. } => accept_box(line.trust, None, Press::Runs),
        RequestAsk::Delete { fault, .. } => {
            delete_box(fault.map(delete_fault), Press::offered(may_delete(fault)))
        }
        RequestAsk::Deleting { .. } => delete_box(None, Press::Runs),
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
fn accept_box(trust: RequestTrust, notice: Option<Notice>, press: Press) -> Element {
    let words = texts();
    rsx! {
        Ask {
            title: words.plain(accept::TITLE),
            body: words.plain(accept_body(trust)),
            confirm: words.plain(accept::CONFIRM),
            kind: ButtonKind::Primary,
            notice,
            press,
        }
    }
}

/// "Delete this request?".
fn delete_box(notice: Option<Notice>, press: Press) -> Element {
    let words = texts();
    rsx! {
        Ask {
            title: words.plain(delete::TITLE),
            body: words.plain(delete::BODY),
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
/// call runs and when another try cannot help.
#[component]
fn Ask(
    title: Message,
    body: Message,
    confirm: Message,
    kind: ButtonKind,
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
            if let Some(notice) = notice {
                NoticeBox { notice }
            }
        }
        Fixed { control: ShellControl::RequestCancel }
        Fixed { control: ShellControl::RequestConfirm }
    }
}
