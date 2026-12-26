// SPDX-License-Identifier: AGPL-3.0-only
//! The commands on the published profiles, the own one and that of a contact: one group of the
//! closed set of [`Command`](super::command::Command), written by the same `commands!` macro.

use super::{command::Reply, interrupts::Care, wire::commands};
use crate::{ContactProfileFetch, MessagingTarget, NetworkId, NodeRoles, OwnProfile, ProfileEdit};

commands! {
    /// One request on published profiles to the owner thread. No `Debug`, as for every command.
    pub(super) enum ProfileCommand {
        PublishOwn {
            network: NetworkId,
            roles: NodeRoles,
            edit: ProfileEdit,
        } -> OwnProfile,
        FetchContact { network: NetworkId, target: MessagingTarget } -> ContactProfileFetch,
    }
}

impl ProfileCommand {
    /// How far this command may be cut short once it runs, as `Command::care` says it for the
    /// others: a fetch is a read, and a publication signs a version and sends it. No wildcard: a
    /// new command must be classed here.
    pub(super) const fn care(&self) -> Care {
        match self {
            Self::FetchContact { .. } => Care::Interruptible,
            Self::PublishOwn { .. } => Care::Whole,
        }
    }
}
