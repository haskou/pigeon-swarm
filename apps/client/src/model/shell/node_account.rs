// SPDX-License-Identifier: AGPL-3.0-only
//! Whether the own node says that it does not have the account: the state
//! behind the notice at the top of every page.
//!
//! The chat runtime asks the node after the first open that failed, when the
//! inbox opens, and then at most once an hour, and reports a usable answer. That
//! the node refuses the queue for first messages is another state
//! ([`LinkState::Partly`](crate::port::chat::LinkState::Partly)), which never
//! raises this notice.

use super::{Link, Refusal, Shell, ShellEffect, Step};
use crate::port::account_at::OwnNodeSays;
use crate::port::chat::StartFault;
use crate::port::first_run::NodeAddress;

/// The runtime reports what the node `node` says about the account. A report
/// about a node that is no longer the saved one is refused.
pub(super) fn reported(shell: &Shell, node: NodeAddress, says: OwnNodeSays) -> Step {
    if !shell.own_node.may_be(&node) {
        return Err(Refusal::Unexpected);
    }
    let mut next = shell.clone();
    next.without_account = match says {
        OwnNodeSays::Held => None,
        OwnNodeSays::NotHeld => Some(node),
    };
    Ok((next, ShellEffect::None))
}

impl Shell {
    /// Whether the own node says that it does not have the account. Not after
    /// another node was saved, and not while the open says that the node takes
    /// no new accounts: that notice says more and stands alone.
    #[must_use]
    pub fn node_lacks_account(&self) -> bool {
        self.link != Link::OpenFailed(StartFault::RegistrationClosed)
            && self
                .without_account
                .as_ref()
                .is_some_and(|node| self.own_node.may_be(node))
    }
}
