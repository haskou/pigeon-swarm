// SPDX-License-Identifier: AGPL-3.0-only
//! The confirmations of the message requests: accept one, delete one, delete
//! all.
//!
//! - Nothing is accepted and nothing is deleted before the second button.
//!   "Cancel" comes first and has the focus; Escape, the backdrop and the cross
//!   cancel too, and none of them stops a call that runs.
//! - No dialog holds the name the sender chose: it is on the page behind.
//! - A refusal stays on the confirmation with its reason. The button is off
//!   when trying again cannot help.

use dioxus::prelude::*;

use super::handlers::ShellControl;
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
use crate::screens::first_run::NoticeBox;
use crate::text::Message;
use crate::text::requests::{accept, delete, list, request};
use crate::text::shell::nodes;

/// The dialog in its state `ask`. `count` is how many requests the list holds
/// now: the title of "Delete all" says it.
#[component]
pub fn RequestModal(ask: RequestAsk, count: usize) -> Element {
    match ask {
        RequestAsk::Accept { line, fault } => rsx! {
            AcceptBox {
                body: texts().plain(accept_body(line.trust)),
                notice: fault.map(accept_fault),
                off: !may_accept(line.trust, fault),
            }
        },
        RequestAsk::Accepting { line, .. } => rsx! {
            AcceptBox { body: texts().plain(accept_body(line.trust)), off: true }
        },
        RequestAsk::Delete { fault, .. } => rsx! {
            DeleteOneBox { notice: fault.map(delete_fault), off: !may_delete(fault) }
        },
        RequestAsk::Deleting { .. } => rsx! {
            DeleteOneBox { off: true }
        },
        RequestAsk::DeleteAll { fault } => rsx! {
            DeleteAllBox { count, notice: fault.map(delete_fault), off: !may_delete(fault) }
        },
        RequestAsk::DeletingAll { count, .. } => rsx! {
            DeleteAllBox { count, off: true }
        },
    }
}

/// "Accept this request?".
#[component]
fn AcceptBox(body: Message, #[props(default)] notice: Option<Notice>, off: bool) -> Element {
    let words = texts();
    rsx! {
        Ask {
            title: words.plain(accept::TITLE),
            body,
            confirm: words.plain(accept::CONFIRM),
            kind: ButtonKind::Primary,
            notice,
            off,
        }
    }
}

/// "Delete this request?".
#[component]
fn DeleteOneBox(#[props(default)] notice: Option<Notice>, off: bool) -> Element {
    let words = texts();
    rsx! {
        Ask {
            title: words.plain(delete::TITLE),
            body: words.plain(delete::BODY),
            confirm: words.plain(request::DELETE),
            kind: ButtonKind::Danger,
            notice,
            off,
        }
    }
}

/// "Delete all {count} requests?".
#[component]
fn DeleteAllBox(count: usize, #[props(default)] notice: Option<Notice>, off: bool) -> Element {
    let words = texts();
    rsx! {
        Ask {
            title: words.words(delete::ALL_TITLE, &counted(count)),
            body: words.words(delete::ALL_BODY, &counted(count)),
            confirm: words.plain(list::DELETE_ALL),
            kind: ButtonKind::Danger,
            notice,
            off,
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
    off: bool,
) -> Element {
    let desk = use_context::<Desk>();
    let cancel = ShellControl::RequestCancel.form().unwrap_or_default();
    rsx! {
        Dialog {
            title,
            backdrop: Backdrop::SeeThrough,
            dismiss: cancel,
            on_escape: move |()| desk.press(ShellControl::RequestCancel),
            actions: rsx! {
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
                    busy: off,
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
