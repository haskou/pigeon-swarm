// SPDX-License-Identifier: AGPL-3.0-only
//! The change of the password of the open profile (ADR 0008 section 2.10). It runs on the owner
//! thread from its first check to its write, with no await: no other command runs beside it.

use super::Session;
use crate::{
    handle::{GatePassword, HandleError, NewPassword, command::Reply, wire::Slot},
    port::{DirectoryConnector, LinkingConnector, NodeConnector},
    profile::PasswordChanged,
};

impl<C> Session<'_, '_, C>
where
    C: NodeConnector + DirectoryConnector + LinkingConnector + 'static,
{
    /// Both passwords are spent here and dropped, wiped, on every path out.
    pub(super) fn change_password(
        &self,
        current: Slot<GatePassword>,
        new: Slot<NewPassword>,
        reply: Reply<PasswordChanged>,
    ) {
        let (current, new) = (current.into_inner(), new.into_inner());
        // The command may have waited in the queue: the caller may have left, or a close arrived,
        // meanwhile. Nothing is read or written before this check, and nothing stops the change
        // after it.
        if self.interrupts.is_cut(&reply) {
            return reply.send(Err(HandleError::Closed));
        }
        let changed = self
            .profile
            .change_password_telling_the_end(current.as_bytes(), new.as_bytes());
        drop((current, new));
        reply.send(changed.map_err(HandleError::PasswordUnchanged));
    }
}
