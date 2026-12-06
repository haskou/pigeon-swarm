// SPDX-License-Identifier: AGPL-3.0-only
//! The commands on usernames (spec 3.6.4 and 3.6.5) and on adding a contact from a found entry:
//! one group of the closed set of [`Command`](super::command::Command), written by the same
//! `commands!` macro, so each field and each answer is a classed type. Each carries a network,
//! the roles of the node, a canonical name and what the user wants, and answers with the typed
//! outcome of the library: no key, signer or account crosses the queue.

use pigeon_core::handle_publication::Published as WantedUsername;
use pigeon_crypto::handle::{index_key::HandleSuffix, name::HandleName};

use super::username_status::UsernameStatus;
use super::{command::Reply, interrupts::Care, wire::commands};
use crate::{
    NetworkId, NodeRoles,
    messenger::AddedContact,
    profile::username::{AccountHandle, HandleLookup, UsernameOutcome},
};

commands! {
    /// One request on usernames to the owner thread. No `Debug`, as for every command.
    pub(super) enum UsernameCommand {
        Publish {
            network: NetworkId,
            roles: NodeRoles,
            wanted: WantedUsername,
        } -> UsernameOutcome,
        Withdraw { network: NetworkId, roles: NodeRoles } -> UsernameOutcome,
        Rename { network: NetworkId, roles: NodeRoles, name: HandleName } -> UsernameOutcome,
        Renew { network: NetworkId, roles: NodeRoles } -> UsernameOutcome,
        Status { network: NetworkId } -> Option<UsernameStatus>,
        Find {
            network: NetworkId,
            roles: NodeRoles,
            name: HandleName,
            suffix: HandleSuffix,
        } -> HandleLookup,
        Search {
            network: NetworkId,
            roles: NodeRoles,
            name: HandleName,
        } -> Vec<AccountHandle>,
        AddFound { entry: AccountHandle, roles: NodeRoles } -> AddedContact,
    }
}

impl UsernameCommand {
    /// How far this command may be cut short once it runs, as `Command::care` says it for the
    /// others: a lookup and a search are reads and leave nothing half done; a publication signs
    /// and keeps its steps and sends them, the add stores a contact and the status asks no node,
    /// so none of them stops half way. No wildcard: a new command must be classed here.
    pub(super) const fn care(&self) -> Care {
        match self {
            Self::Find { .. } | Self::Search { .. } => Care::Interruptible,
            Self::Publish { .. }
            | Self::Withdraw { .. }
            | Self::Rename { .. }
            | Self::Renew { .. }
            | Self::Status { .. }
            | Self::AddFound { .. } => Care::Whole,
        }
    }
}
