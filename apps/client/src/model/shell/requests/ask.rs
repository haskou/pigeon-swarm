// SPDX-License-Identifier: AGPL-3.0-only
//! The questions about the message requests and what their answers do: accept
//! one, delete one, delete all.
//!
//! Nothing is accepted or deleted before the confirmation, and a call that runs
//! is neither repeated nor cancelled. A refusal stays in the question with its
//! reason; only a full history is said on the page, beside the two ways to make
//! room. An answer of another operation changes nothing, with one exception:
//! an accept or a deletion that succeeded reads the lists again, whoever waits.

use super::{Chosen, Said, Texts, may_accept};
use crate::model::shell::{Link, Op, Refusal, Shell, ShellEffect, Step};
use crate::port::chat::{
    AcceptFault, Accepted, AccountKey, RequestDeleteFault, RequestLine, TextsFault,
};

/// Whether a deletion can be tried again after one that failed with `fault`.
#[must_use]
pub const fn may_delete(fault: Option<RequestDeleteFault>) -> bool {
    !matches!(
        fault,
        Some(RequestDeleteFault::Unreadable | RequestDeleteFault::Closed)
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
    /// "Delete all requests?". Its title counts the rows of the list as it is
    /// now.
    DeleteAll {
        /// Why the last deletion failed.
        fault: Option<RequestDeleteFault>,
    },
    /// The deletion of every request runs, for the operation `op`.
    DeletingAll {
        /// The count the person confirmed.
        count: usize,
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
            | Self::DeleteAll { .. }
            | Self::DeletingAll { .. } => None,
        }
    }

    /// The request the dialog is about; `None` for all of them.
    pub(super) const fn line_mut(&mut self) -> Option<&mut RequestLine> {
        match self {
            Self::Accept { line, .. }
            | Self::Accepting { line, .. }
            | Self::Delete { line, .. }
            | Self::Deleting { line, .. } => Some(line),
            Self::DeleteAll { .. } | Self::DeletingAll { .. } => None,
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

/// "Delete all" over the list: its confirmation. A list with no row has
/// nothing it could delete.
pub(in crate::model::shell) fn ask_delete_all(shell: &Shell) -> Step {
    let shown = shell.requests_pane().is_some();
    if !shell.uncovered() || !shown || shell.requests.rows().is_empty() {
        return Err(Refusal::Unexpected);
    }
    Ok(asking(shell, RequestAsk::DeleteAll { fault: None }))
}

/// "Cancel", the cross, the backdrop or Escape: nothing is accepted and
/// nothing is deleted. A call that runs cannot be cancelled.
pub(in crate::model::shell) fn cancel(shell: &Shell) -> Step {
    match shell.request_ask {
        Some(
            RequestAsk::Accept { .. } | RequestAsk::Delete { .. } | RequestAsk::DeleteAll { .. },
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
            | RequestAsk::DeletingAll { .. },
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
        RequestAsk::DeleteAll { fault } if may_delete(fault) => (
            RequestAsk::DeletingAll {
                count: shell.requests.rows().len(),
                op,
            },
            ShellEffect::DeleteAllRequests { op },
        ),
        RequestAsk::Delete { .. } | RequestAsk::DeleteAll { .. } => {
            return Err(Refusal::Unexpected);
        }
        RequestAsk::Accepting { .. }
        | RequestAsk::Deleting { .. }
        | RequestAsk::DeletingAll { .. } => return Err(Refusal::Busy),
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
            | RequestAsk::DeleteAll { .. }
            | RequestAsk::DeletingAll { .. },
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
            | RequestAsk::DeleteAll { .. }
            | RequestAsk::DeletingAll { .. },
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

/// The answer of `delete_all_requests` of the operation `op`: how many stay
/// because this device cannot read them.
pub(in crate::model::shell) fn all_deleted(
    shell: &Shell,
    op: Op,
    answer: Result<usize, RequestDeleteFault>,
) -> Step {
    let waited = matches!(
        shell.request_ask,
        Some(RequestAsk::DeletingAll { op: asked, .. }) if asked == op
    );
    match answer {
        Ok(rest) => {
            if !waited {
                if !matches!(shell.link, Link::Open(_)) {
                    return Err(Refusal::Unexpected);
                }
                return Ok(shell.clone().reading_requests());
            }
            let mut next = Shell {
                request_ask: None,
                ..shell.clone()
            };
            if let Some(list) = &mut next.requests.list {
                list.rows.clear();
                list.unreadable = list.unreadable.max(rest);
            }
            // Settled by what is left, so it says "all" only when nothing is.
            Ok(next.saying(Said::DeletedAll).settled().reading_requests())
        }
        Err(fault) if waited => {
            let fault = Some(fault);
            Ok(asking(shell, RequestAsk::DeleteAll { fault }))
        }
        Err(_) => Err(Refusal::Unexpected),
    }
}
