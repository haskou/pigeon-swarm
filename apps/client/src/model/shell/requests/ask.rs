// SPDX-License-Identifier: AGPL-3.0-only
//! The questions about the message requests and what their answers do: accept
//! one, delete one, delete many.
//!
//! Nothing is accepted or deleted before the confirmation, and a call that runs
//! is neither repeated nor cancelled. A refusal stays in the question with its
//! reason; only a full history is said on the page, beside the two ways to make
//! room. An answer of another operation changes nothing, with one exception:
//! an accept or a deletion that succeeded reads the lists again, whoever waits.
//!
//! The question about many keeps the requests it was opened over, whatever the
//! list shows meanwhile: its number, its call and the rows that go are those.
//! "Delete all" and "Delete what cannot be read" are this one question over two
//! sets.

use super::{Chosen, Said, Texts, may_accept};
use crate::model::shell::{Link, Op, Refusal, Shell, ShellEffect, Step};
use crate::port::chat::{
    AcceptFault, Accepted, AccountKey, RequestDeleteFault, RequestLine, RequestSet,
    RequestsDeleted, TextsFault,
};

/// Whether a deletion can be tried again after one that failed with `fault`: not
/// after a record that does not read back, which a second press meets again, and
/// not once the account is closed.
#[must_use]
pub const fn may_delete(fault: Option<RequestDeleteFault>) -> bool {
    !matches!(
        fault,
        Some(
            RequestDeleteFault::Unreadable
                | RequestDeleteFault::HistoryUnreadable
                | RequestDeleteFault::Closed
        )
    )
}

/// The dialog of the message requests, over the shell. It keeps its request
/// whatever the list does: its answer decides, and it never moves to another
/// row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequestAsk {
    /// "Accept this request?". `fault` says why the accept before it failed.
    Accept {
        /// The request.
        line: RequestLine,
        /// Why the last accept failed.
        fault: Option<AcceptFault>,
    },
    /// The accept of the request runs, for the operation `op`.
    Accepting {
        /// The request.
        line: RequestLine,
        /// The operation that asked.
        op: Op,
    },
    /// "Delete this request?". `fault` says why the deletion before it failed.
    Delete {
        /// The request.
        line: RequestLine,
        /// Why the last deletion failed.
        fault: Option<RequestDeleteFault>,
    },
    /// The deletion of the request runs, for the operation `op`.
    Deleting {
        /// The request.
        line: RequestLine,
        /// The operation that asked.
        op: Op,
    },
    /// "Delete these requests?", asked by "Delete all" and by "Delete what
    /// cannot be read".
    DeleteMany {
        /// The requests of the moment of the press: the title counts them.
        requests: RequestSet,
        /// Why the last deletion failed.
        fault: Option<RequestDeleteFault>,
    },
    /// The deletion of the requests runs, for the operation `op`.
    DeletingMany {
        /// The requests the person confirmed.
        requests: RequestSet,
        /// The operation that asked.
        op: Op,
    },
}

impl RequestAsk {
    /// The request that the dialog asks about, while no call for it runs.
    pub(super) const fn asked(&self) -> Option<&RequestLine> {
        match self {
            Self::Accept { line, .. } | Self::Delete { line, .. } => Some(line),
            Self::Accepting { .. }
            | Self::Deleting { .. }
            | Self::DeleteMany { .. }
            | Self::DeletingMany { .. } => None,
        }
    }

    /// The request the dialog is about; `None` when it is about many.
    pub(super) const fn line_mut(&mut self) -> Option<&mut RequestLine> {
        match self {
            Self::Accept { line, .. }
            | Self::Accepting { line, .. }
            | Self::Delete { line, .. }
            | Self::Deleting { line, .. } => Some(line),
            Self::DeleteMany { .. } | Self::DeletingMany { .. } => None,
        }
    }
}

/// This shell with the dialog `ask` open.
fn asking(shell: &Shell, ask: RequestAsk) -> (Shell, ShellEffect) {
    let next = Shell {
        request_ask: Some(ask),
        ..shell.clone()
    };
    (next, ShellEffect::None)
}

/// The chosen request, when a press on it can open a dialog now.
fn pressed(shell: &Shell) -> Result<&Chosen, Refusal> {
    if !shell.uncovered() {
        return Err(Refusal::Unexpected);
    }
    let chosen = shell.chosen_request().ok_or(Refusal::Unexpected)?;
    if chosen.checking() {
        return Err(Refusal::Busy);
    }
    Ok(chosen)
}

/// "Accept" on the chosen request: its confirmation.
pub(in crate::model::shell) fn ask_accept(shell: &Shell) -> Step {
    let chosen = pressed(shell)?;
    if !chosen.may_accept() {
        return Err(Refusal::Paused);
    }
    let line = chosen.line.clone();
    let (mut next, effect) = asking(shell, RequestAsk::Accept { line, fault: None });
    next.change_pane(|pane| pane.full = false);
    Ok((next, effect))
}

/// "Delete" on the chosen request: its confirmation.
pub(in crate::model::shell) fn ask_delete(shell: &Shell) -> Step {
    let line = pressed(shell)?.line.clone();
    Ok(asking(shell, RequestAsk::Delete { line, fault: None }))
}

/// "Delete all" over the list: the confirmation for the rows it has now.
pub(in crate::model::shell) fn ask_delete_all(shell: &Shell) -> Step {
    let keys = shell.requests.rows().iter().map(RequestLine::key);
    ask_delete_set(shell, RequestSet::Listed(keys.collect()))
}

/// "Delete what cannot be read": the confirmation for the requests with no row
/// that can be deleted now.
pub(in crate::model::shell) fn ask_delete_unreadable(shell: &Shell) -> Step {
    let keys = shell.requests.deletable().to_vec();
    ask_delete_set(shell, RequestSet::Unreadable(keys))
}

/// The confirmation for `requests`. With none there is nothing to delete.
fn ask_delete_set(shell: &Shell, requests: RequestSet) -> Step {
    if !shell.uncovered() || shell.requests_pane().is_none() || requests.count() == 0 {
        return Err(Refusal::Unexpected);
    }
    let fault = None;
    Ok(asking(shell, RequestAsk::DeleteMany { requests, fault }))
}

/// "Cancel", the cross, the backdrop or Escape: nothing is accepted and
/// nothing is deleted. A call that runs cannot be cancelled.
pub(in crate::model::shell) fn cancel(shell: &Shell) -> Step {
    match shell.request_ask {
        Some(
            RequestAsk::Accept { .. } | RequestAsk::Delete { .. } | RequestAsk::DeleteMany { .. },
        ) => {
            let next = Shell {
                request_ask: None,
                ..shell.clone()
            };
            Ok((next.settled(), ShellEffect::None))
        }
        Some(
            RequestAsk::Accepting { .. }
            | RequestAsk::Deleting { .. }
            | RequestAsk::DeletingMany { .. },
        ) => Err(Refusal::Busy),
        None => Err(Refusal::Unexpected),
    }
}

/// The button that does what the dialog asks.
pub(in crate::model::shell) fn confirm(shell: &Shell) -> Step {
    let ask = shell.request_ask.clone().ok_or(Refusal::Unexpected)?;
    let mut next = shell.clone();
    let op = next.take_op();
    let (ask, effect) = match ask {
        RequestAsk::Accept { line, fault } => {
            if !may_accept(line.trust, fault) {
                return Err(Refusal::Paused);
            }
            let request = line.key();
            (
                RequestAsk::Accepting { line, op },
                ShellEffect::AcceptRequest { op, request },
            )
        }
        RequestAsk::Delete { line, fault } if may_delete(fault) => {
            let request = line.key();
            (
                RequestAsk::Deleting { line, op },
                ShellEffect::DeleteRequest { op, request },
            )
        }
        RequestAsk::DeleteMany { requests, fault } if may_delete(fault) => {
            let asked = requests.clone();
            (
                RequestAsk::DeletingMany { requests, op },
                ShellEffect::DeleteRequests {
                    op,
                    requests: asked,
                },
            )
        }
        RequestAsk::Delete { .. } | RequestAsk::DeleteMany { .. } => {
            return Err(Refusal::Unexpected);
        }
        RequestAsk::Accepting { .. }
        | RequestAsk::Deleting { .. }
        | RequestAsk::DeletingMany { .. } => return Err(Refusal::Busy),
    };
    next.request_ask = Some(ask);
    Ok((next, effect))
}

/// The lists after the request of `account` ended here: its row goes at once,
/// the requests are read again, and the contacts after them when `contact`.
fn ended(mut shell: Shell, account: AccountKey, contact: bool) -> (Shell, ShellEffect) {
    shell.requests.contacts_due |= contact;
    shell.without_request(account).reading_requests()
}

/// A success nobody waits for any more: the lists are read again, while an
/// account is open.
fn ended_late(shell: &Shell, account: AccountKey, contact: bool) -> Step {
    if !matches!(shell.link, Link::Open(_)) {
        return Err(Refusal::Unexpected);
    }
    Ok(ended(shell.clone(), account, contact))
}

/// The answer of `accept_request` of the operation `op` for `with`. After a
/// refusal the dialog stays with the reason, and the list is read again.
pub(in crate::model::shell) fn accepted(
    shell: &Shell,
    op: Op,
    with: AccountKey,
    answer: Result<Accepted, AcceptFault>,
) -> Step {
    let line = match &shell.request_ask {
        Some(RequestAsk::Accepting { line, op: asked }) if *asked == op && line.account == with => {
            line.clone()
        }
        Some(
            RequestAsk::Accept { .. }
            | RequestAsk::Accepting { .. }
            | RequestAsk::Delete { .. }
            | RequestAsk::Deleting { .. }
            | RequestAsk::DeleteMany { .. }
            | RequestAsk::DeletingMany { .. },
        )
        | None => {
            return answer.map_or(Err(Refusal::Unexpected), |_| ended_late(shell, with, true));
        }
    };
    let closed = Shell {
        request_ask: None,
        ..shell.clone()
    };
    Ok(match answer {
        Ok(done) => ended(closed.saying(Said::Accepted(done)), with, true),
        Err(AcceptFault::Gone) => closed.saying(Said::Gone).reading_requests(),
        Err(AcceptFault::HistoryFull) => {
            let mut next = closed.settled();
            next.change_pane(|pane| pane.full = pane.chosen.is_some());
            next.reading_requests()
        }
        Err(fault) => {
            let unreadable = fault == AcceptFault::Unreadable;
            let fault = Some(fault);
            let (mut next, _) = asking(shell, RequestAsk::Accept { line, fault });
            if unreadable {
                next.change_chosen(|chosen| {
                    chosen.texts = Texts::Failed(TextsFault::Unreadable);
                });
            }
            next.settled().reading_requests()
        }
    })
}

/// The answer of `delete_request` of the operation `op` for `with`. A request
/// that is none any more closes the dialog; any other refusal stays in it.
pub(in crate::model::shell) fn deleted(
    shell: &Shell,
    op: Op,
    with: AccountKey,
    answer: Result<(), RequestDeleteFault>,
) -> Step {
    let line = match &shell.request_ask {
        Some(RequestAsk::Deleting { line, op: asked }) if *asked == op && line.account == with => {
            line.clone()
        }
        Some(
            RequestAsk::Accept { .. }
            | RequestAsk::Accepting { .. }
            | RequestAsk::Delete { .. }
            | RequestAsk::Deleting { .. }
            | RequestAsk::DeleteMany { .. }
            | RequestAsk::DeletingMany { .. },
        )
        | None => {
            return answer.map_or(Err(Refusal::Unexpected), |()| {
                ended_late(shell, with, false)
            });
        }
    };
    let closed = Shell {
        request_ask: None,
        ..shell.clone()
    };
    Ok(match answer {
        Ok(()) => ended(closed.saying(Said::Deleted), with, false),
        Err(RequestDeleteFault::NotARequest) => ended(closed.saying(Said::Gone), with, false),
        Err(RequestDeleteFault::Accepted) => ended(closed.saying(Said::Gone), with, true),
        Err(
            fault @ (RequestDeleteFault::Unreadable
            | RequestDeleteFault::HistoryUnreadable
            | RequestDeleteFault::Store
            | RequestDeleteFault::Closed
            | RequestDeleteFault::Unclassified),
        ) => {
            let fault = Some(fault);
            let (next, effect) = asking(shell, RequestAsk::Delete { line, fault });
            (next.settled(), effect)
        }
    })
}

/// The answer of `delete_requests` of the operation `op`. The rows that were
/// asked about go and no other does; the page says what the answer counts.
pub(in crate::model::shell) fn many_deleted(
    shell: &Shell,
    op: Op,
    answer: Result<RequestsDeleted, RequestDeleteFault>,
) -> Step {
    let requests = match &shell.request_ask {
        Some(RequestAsk::DeletingMany {
            requests,
            op: asked,
        }) if *asked == op => requests.clone(),
        Some(
            RequestAsk::Accept { .. }
            | RequestAsk::Accepting { .. }
            | RequestAsk::Delete { .. }
            | RequestAsk::Deleting { .. }
            | RequestAsk::DeleteMany { .. }
            | RequestAsk::DeletingMany { .. },
        )
        | None => {
            if answer.is_err() || !matches!(shell.link, Link::Open(_)) {
                return Err(Refusal::Unexpected);
            }
            return Ok(shell.clone().reading_requests());
        }
    };
    Ok(match answer {
        Ok(done) => {
            let mut next = Shell {
                request_ask: None,
                ..shell.clone()
            };
            next.requests.forget_many(&requests, done);
            next.saying(Said::of(done)).settled().reading_requests()
        }
        Err(fault) => {
            let fault = Some(fault);
            let (next, effect) = asking(shell, RequestAsk::DeleteMany { requests, fault });
            (next.settled(), effect)
        }
    })
}
