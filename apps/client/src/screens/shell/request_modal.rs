// SPDX-License-Identifier: AGPL-3.0-only
//! The confirmations of the message requests: accept one, delete one, delete
//! many.
//!
//! - Nothing is accepted and nothing is deleted before the second button.
//!   "Cancel" comes first and has the focus; Escape, the backdrop and the cross
//!   cancel too, and none of them stops a call that runs. The app can be
//!   locked from the dialog then.
//! - The name the sender chose is in no title, button or sentence. A question
//!   about one request shows it in a box of its own, with the account number and
//!   how far it was compared; one about many names nobody. Its title says how
//!   many, and the dialog is described by its body.
//! - A refusal stays on the confirmation with its reason. The button is off
//!   when trying again cannot help.

use dioxus::prelude::*;

use super::handlers::ShellControl;
use super::parts::{LockWhile, NameNoteBox, NodesNote, WHO_AND_NODES, WHO_ID, late_name};
use super::requests::SenderWho;
use super::{Desk, Fixed};
use crate::components::action::ActionButton;
use crate::components::button::ButtonKind;
use crate::components::dialog::{Backdrop, Dialog};
use crate::components::doing::{Doing, Work};
use crate::components::note::{NoteKind, NoteLine, NoticeBox};
use crate::components::texts::texts;
use crate::model::first_run::strings::Notice;
use crate::model::shell::requests::ask::may_delete;
use crate::model::shell::requests::may_accept;
use crate::model::shell::strings::add::PERSON_NODE;
use crate::model::shell::strings::requests::{accept_body, accept_fault, counted, delete_fault};
use crate::model::shell::{NoteSays, RequestAsk};
use crate::port::chat::{RequestLine, RequestSet};
use crate::text::Message;
use crate::text::requests::{accept, delete, request};
use crate::text::shell::nodes;

/// The id of the body of a question about many requests: a dialog about nobody
/// is described by it.
const BODY_ID: &str = "dialog-requests-body";

/// The dialog in its state `ask`. `says` is the note on the name of the request.
#[component]
pub fn RequestModal(ask: RequestAsk, says: NoteSays) -> Element {
    match ask {
        RequestAsk::Accept { line, fault } => {
            let press = Press::offered(may_accept(line.trust, fault));
            accept_box(line, says, fault.map(accept_fault), press)
        }
        RequestAsk::Accepting { line, .. } => accept_box(line, says, None, Press::Runs),
        RequestAsk::Delete { line, fault } => delete_box(
            line,
            says,
            fault.map(delete_fault),
            Press::offered(may_delete(fault)),
        ),
        RequestAsk::Deleting { line, .. } => delete_box(line, says, None, Press::Runs),
        RequestAsk::DeleteMany { requests, fault } => delete_many_box(
            &requests,
            fault.map(delete_fault),
            Press::offered(may_delete(fault)),
        ),
        RequestAsk::DeletingMany { requests, .. } => delete_many_box(&requests, None, Press::Runs),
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
fn accept_box(line: RequestLine, says: NoteSays, notice: Option<Notice>, press: Press) -> Element {
    let words = texts();
    rsx! {
        Ask {
            title: words.plain(accept::TITLE),
            body: words.plain(accept_body(line.trust)),
            who: line,
            says,
            nodes: words.plain(PERSON_NODE),
            confirm: words.plain(accept::CONFIRM),
            kind: ButtonKind::Primary,
            work: Work::AcceptingRequest,
            notice,
            press,
        }
    }
}

/// "Delete this request?".
fn delete_box(line: RequestLine, says: NoteSays, notice: Option<Notice>, press: Press) -> Element {
    let words = texts();
    rsx! {
        Ask {
            title: words.plain(delete::TITLE),
            body: words.plain(delete::BODY),
            who: line,
            says,
            confirm: words.plain(request::DELETE),
            kind: ButtonKind::Danger,
            notice,
            press,
        }
    }
}

/// "Delete {count} requests?", of the list or of those that cannot be read.
fn delete_many_box(requests: &RequestSet, notice: Option<Notice>, press: Press) -> Element {
    let words = texts();
    let count = counted(requests.count());
    let (title, body) = match requests {
        RequestSet::Listed(_) => (delete::ALL_TITLE, delete::ALL_BODY),
        RequestSet::Unreadable(_) => (delete::UNREADABLE_TITLE, delete::UNREADABLE_BODY),
    };
    rsx! {
        Ask {
            title: words.words(title, &count),
            body: words.words(body, &count),
            confirm: words.plain(request::DELETE),
            kind: ButtonKind::Danger,
            notice,
            press,
        }
    }
}

/// A question with "Cancel" and the button `confirm`, which is off while the
/// call runs and when another try cannot help. `who` is the request it is about,
/// when it is about one, `says` the note on its name, and `nodes` what the owner
/// of the node of that person sees after a yes. It has the status region
/// of the page then, which says the `work`, when it has one, while the call runs.
#[component]
fn Ask(
    title: Message,
    body: Message,
    who: Option<RequestLine>,
    #[props(default)] says: NoteSays,
    #[props(default)] nodes: Option<Message>,
    confirm: Message,
    kind: ButtonKind,
    #[props(default)] work: Option<Work>,
    notice: Option<Notice>,
    press: Press,
) -> Element {
    let desk = use_context::<Desk>();
    let cancel = ShellControl::RequestCancel.form().unwrap_or_default();
    let one = who.is_some();
    let about = match (one, nodes.is_some()) {
        (true, true) => WHO_AND_NODES,
        (true, false) => WHO_ID,
        (false, _) => BODY_ID,
    };
    let now = if press == Press::Runs {
        work
    } else {
        late_name(says, notice.is_some())
    };
    rsx! {
        Dialog {
            title,
            backdrop: Backdrop::SeeThrough,
            dismiss: cancel,
            on_escape: move |()| desk.press(ShellControl::RequestCancel),
            step: press as u8,
            about,
            scrolls: true,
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
            p { id: (!one).then_some(BODY_ID), "{body}" }
            if let Some(line) = who {
                SenderWho { line }
                NameNoteBox { says }
            }
            if let Some(notice) = notice {
                NoticeBox { notice }
            }
            if let Some(text) = nodes {
                NodesNote {
                    NoteLine { kind: NoteKind::Info, text }
                }
            }
            if one {
                Doing { now }
            }
        }
        Fixed { control: ShellControl::RequestCancel }
        Fixed { control: ShellControl::RequestConfirm }
    }
}
