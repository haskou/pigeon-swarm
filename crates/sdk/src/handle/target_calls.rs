// SPDX-License-Identifier: AGPL-3.0-only
//! The call of the handle that makes the messaging target of a held contact: it queues the read
//! of the same name and gives what the call of the [`Messenger`](crate::Messenger) gives.

use std::future::Future;

use super::{Handle, HandleError, local_read::LocalRead, wire::Slot};
use crate::{MessagingTarget, NodeRoles, identifiers::AccountId};

impl Handle {
    /// The target of the contact `account` this profile holds, at the nodes kept with it or, when
    /// it has none, at the directory node of `roles`: [`Messenger::target_of_contact`]. A send to
    /// it `Put`s only at the node that a held grant of the contact names, and goes through the
    /// intro queue at a node of the target when it holds none. Reads the store only and asks no
    /// node.
    ///
    /// [`Messenger::target_of_contact`]: crate::Messenger::target_of_contact
    pub fn target_of_contact(
        &self,
        account: &AccountId,
        roles: &NodeRoles,
    ) -> impl Future<Output = Result<MessagingTarget, HandleError>> + Send + use<> {
        self.read(|reply| LocalRead::TargetOfContact {
            account: Slot::new(*account),
            roles: Slot::new(roles.clone()),
            reply,
        })
    }
}
