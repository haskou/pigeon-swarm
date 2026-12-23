// SPDX-License-Identifier: AGPL-3.0-only
//! The link to the node: the open of the account, a retry after it failed,
//! and the changes the inbox loop reports.

use super::{Chats, Contacts, Refusal, Shell, ShellEffect, Step};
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
    /// is open with its inbox, and this device still belongs to it.
    pub(super) const fn sends_again(self) -> bool {
        match self {
            Self::Open(LinkState::Connected | LinkState::Unreachable) => true,
            Self::Open(LinkState::DeviceRemoved | LinkState::Closed)
            | Self::Opening
            | Self::OpenFailed(_) => false,
        }
    }
}

/// Whether a new open can mend `fault`. An account that is not open, a device
/// that was removed and an account that is closed stay so.
#[must_use]
pub const fn can_retry(fault: StartFault) -> bool {
    match fault {
        StartFault::Unreachable | StartFault::Refused | StartFault::Unclassified => true,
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

/// The answer of `start`.
pub(super) fn started(shell: &Shell, answer: Result<StartReport, StartFault>) -> Step {
    match shell.link {
        Link::Opening => {}
        Link::Open(_) | Link::OpenFailed(_) => return Err(Refusal::Unexpected),
    }
    match answer {
        Ok(report) => {
            let next = Shell {
                link: Link::Open(LinkState::Connected),
                me: Some(report.me),
                contacts: Contacts::replaced(report.contacts, &[]),
                chats: Chats::opened(report.chats),
                ..shell.clone()
            };
            // The report holds no message requests: they are read now.
            Ok(next.reading_requests())
        }
        Err(fault) => {
            let next = Shell {
                link: Link::OpenFailed(fault),
                ..shell.clone()
            };
            Ok((next, ShellEffect::None))
        }
    }
}

/// The inbox loop reports the link. Only an open account has one.
pub(super) fn changed(shell: &Shell, state: LinkState) -> Step {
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
