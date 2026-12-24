// SPDX-License-Identifier: AGPL-3.0-only
//! The link to the node: the open of the account, a retry after it failed, by
//! the person or by the runtime itself, and the changes the inbox loop reports.

use super::{Refusal, Shell, ShellEffect, Step, lock, requests};
use crate::port::chat::{LinkState, StartFault, StartReport};

/// The link to the node, as the shell shows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Link {
    /// The account opens in the chat runtime.
    Opening,
    /// The account is open; the inbox loop reports the state of the link.
    Open(LinkState),
    /// The account did not open.
    OpenFailed(StartFault),
}

impl Link {
    /// Whether the runtime sends waiting messages again by itself: the account
    /// is open with its inbox, or is opened by itself once its node is back, and
    /// this device still belongs to it.
    pub(super) const fn sends_again(self) -> bool {
        match self {
            Self::Open(LinkState::Connected | LinkState::Partly | LinkState::Unreachable)
            | Self::OpenFailed(StartFault::Unreachable) => true,
            Self::Open(LinkState::DeviceRemoved | LinkState::Closed)
            | Self::Opening
            | Self::OpenFailed(
                StartFault::NotOpen
                | StartFault::Refused
                | StartFault::RegistrationClosed
                | StartFault::DeviceRemoved
                | StartFault::Closed
                | StartFault::Unclassified,
            ) => false,
        }
    }
}

/// Whether a new open can mend `fault`. An account that is not open, a device
/// that was removed and an account that is closed stay so.
#[must_use]
pub const fn can_retry(fault: StartFault) -> bool {
    match fault {
        StartFault::Unreachable
        | StartFault::Refused
        | StartFault::RegistrationClosed
        | StartFault::Unclassified => true,
        StartFault::NotOpen | StartFault::DeviceRemoved | StartFault::Closed => false,
    }
}

/// "Try again" after an open that failed.
pub(super) fn retry(shell: &Shell) -> Step {
    match shell.link {
        Link::OpenFailed(fault) if can_retry(fault) => Ok((
            Shell {
                link: Link::Opening,
                ..shell.clone()
            },
            ShellEffect::Start,
        )),
        Link::Opening => Err(Refusal::Busy),
        Link::OpenFailed(_) | Link::Open(_) => Err(Refusal::Unexpected),
    }
}

/// The answer of `start`. An account whose device was removed is locked.
pub(super) fn started(shell: &Shell, answer: Result<StartReport, StartFault>) -> Step {
    match shell.link {
        Link::Opening => {}
        Link::Open(_) | Link::OpenFailed(_) => return Err(Refusal::Unexpected),
    }
    let mut next = shell.clone();
    Ok(match answer {
        Ok(report) => {
            next.link = Link::Open(LinkState::Connected);
            next.me = Some(report.me);
            // The report holds no message requests.
            requests::due_after(
                next.with_report(Ok(report.contacts), report.chats.map(|page| *page)),
            )
        }
        Err(StartFault::DeviceRemoved) => lock::removed(shell),
        Err(fault) => {
            next.link = Link::OpenFailed(fault);
            (next, ShellEffect::None)
        }
    })
}

/// The runtime opened the account by itself after its node was away, or found
/// that it cannot. A press of "Try again" may wait for its answer: that one
/// says why it failed. An account whose device was removed is locked.
pub(super) fn opened(shell: &Shell, answer: Result<(), StartFault>) -> Step {
    if answer == Err(StartFault::DeviceRemoved) {
        return Ok(lock::removed(shell));
    }
    let link = match (shell.link, answer) {
        (Link::OpenFailed(fault), answer) if can_retry(fault) => {
            answer.map_or_else(Link::OpenFailed, |()| Link::Open(LinkState::Connected))
        }
        (Link::Opening, Ok(())) => Link::Open(LinkState::Connected),
        (Link::Opening | Link::OpenFailed(_) | Link::Open(_), _) => {
            return Err(Refusal::Unexpected);
        }
    };
    let next = Shell {
        link,
        ..shell.clone()
    };
    Ok(match (link, &next.me) {
        // The person could not be read before. The lists and the message
        // requests are looked at with the answer.
        (Link::Open(_), None) => (next, ShellEffect::ReadStored),
        // A list that could not be read before is read again, and the message
        // requests always: what the runtime said of them before was refused.
        (Link::Open(_), Some(_)) => requests::due_after(if next.lists_known() {
            (next, ShellEffect::None)
        } else {
            next.reloading()
        }),
        (Link::Opening | Link::OpenFailed(_), _) => (next, ShellEffect::None),
    })
}

/// The inbox loop reports the link. Only an open account has one. That this
/// device was removed is taken in every state: it locks the app.
pub(super) fn changed(shell: &Shell, state: LinkState) -> Step {
    if state == LinkState::DeviceRemoved {
        return Ok(lock::removed(shell));
    }
    match shell.link {
        Link::Open(_) => Ok((
            Shell {
                link: Link::Open(state),
                ..shell.clone()
            },
            ShellEffect::None,
        )),
        Link::Opening | Link::OpenFailed(_) => Err(Refusal::Unexpected),
    }
}
