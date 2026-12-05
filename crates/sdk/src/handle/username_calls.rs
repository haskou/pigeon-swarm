// SPDX-License-Identifier: AGPL-3.0-only
//! The calls of the handle on usernames: each queues the command of the same name and gives what
//! the call of the library gives. A name the user typed is made canonical here, before anything
//! is queued: a name that breaks a rule of spec 3.6.3 is refused at the call, with the rule it
//! breaks and no character of the name.

use std::future::Future;

use pigeon_core::handle_publication::{PublicationState, Published};
use pigeon_crypto::handle::{index_key::HandleSuffix, name::HandleName};

use super::{
    Handle, HandleError, UsernameStatus, call::Call, command::Command,
    username_command::UsernameCommand, wire::Slot,
};
use crate::{
    NetworkId, NodeRoles,
    messenger::AddedContact,
    profile::username::{AccountHandle, HandleLookup, UsernameOutcome},
};

impl Handle {
    /// Makes `network` hold the username `typed` in `state`: [`Profile::publish_username`], over
    /// the directory node of `roles`. A repeated choice signs nothing
    /// ([`UsernameOutcome::Unchanged`]); a different name is a rename, which the library limits
    /// to one in 24 hours.
    ///
    /// # Errors
    /// The future gives [`HandleError::UsernameName`] for a name that breaks a rule of the format
    /// (nothing is queued); [`HandleError::Username`] for what the library refuses (a reserved
    /// name, a rename too soon, a full key, a stale version, a request that did not complete) and
    /// [`HandleError::Sdk`] with `OwnDeviceRemoved` for a removed device.
    ///
    /// [`Profile::publish_username`]: crate::Profile::publish_username
    pub fn publish_username(
        &self,
        network: &NetworkId,
        roles: &NodeRoles,
        typed: &str,
        state: PublicationState,
    ) -> impl Future<Output = Result<UsernameOutcome, HandleError>> + Send + use<> {
        match HandleName::normalize(typed) {
            Ok(name) => self.call(|reply| {
                Command::Username(UsernameCommand::Publish {
                    network: Slot::new(network.clone()),
                    roles: Slot::new(roles.clone()),
                    wanted: Slot::new(Published { name, state }),
                    reply,
                })
            }),
            Err(refused) => Call::Refused(Some(HandleError::UsernameName(refused))),
        }
    }

    /// Withdraws the username this device published in `network`: [`Profile::publish_username`]
    /// with the name the store holds, in the state not published. The entry stays readable as a
    /// withdrawal ([`LookedUp::Withdrawn`](crate::profile::username::LookedUp::Withdrawn)). A
    /// network with no username gives [`UsernameOutcome::Unchanged`] and dials no node.
    ///
    /// # Errors
    /// As [`Handle::publish_username`].
    ///
    /// [`Profile::publish_username`]: crate::Profile::publish_username
    pub fn withdraw_username(
        &self,
        network: &NetworkId,
        roles: &NodeRoles,
    ) -> impl Future<Output = Result<UsernameOutcome, HandleError>> + Send + use<> {
        self.call(|reply| {
            Command::Username(UsernameCommand::Withdraw {
                network: Slot::new(network.clone()),
                roles: Slot::new(roles.clone()),
                reply,
            })
        })
    }

    /// Changes the username published in `network` to `typed`, keeping how findable it is: the old
    /// name is withdrawn and the new one published, in that order (spec 3.6.5). At most one rename
    /// per 24 hours.
    ///
    /// # Errors
    /// [`HandleError::UsernameName`] for a name that breaks a rule of the format (nothing is
    /// queued); [`HandleError::NoUsername`] when no username is published; as
    /// [`Handle::publish_username`], with `RenameTooSoon` and `RenameIncomplete` (the old name was
    /// withdrawn and the new entry was refused: the user picks another name, the handle never
    /// takes the old one back alone).
    pub fn rename_username(
        &self,
        network: &NetworkId,
        roles: &NodeRoles,
        typed: &str,
    ) -> impl Future<Output = Result<UsernameOutcome, HandleError>> + Send + use<> {
        match HandleName::normalize(typed) {
            Ok(name) => self.call(|reply| {
                Command::Username(UsernameCommand::Rename {
                    network: Slot::new(network.clone()),
                    roles: Slot::new(roles.clone()),
                    name: Slot::new(name),
                    reply,
                })
            }),
            Err(refused) => Call::Refused(Some(HandleError::UsernameName(refused))),
        }
    }

    /// The username this device published in `network`, how findable it is and from when it may
    /// be renamed, or `None` before the first publication: [`Profile::own_username`]. Reads the
    /// store only; no node is asked.
    ///
    /// [`Profile::own_username`]: crate::Profile::own_username
    pub fn username_status(
        &self,
        network: &NetworkId,
    ) -> impl Future<Output = Result<Option<UsernameStatus>, HandleError>> + Send + use<> {
        self.call(|reply| {
            Command::Username(UsernameCommand::Status {
                network: Slot::new(network.clone()),
                reply,
            })
        })
    }

    /// Looks up the full handle `typed#suffix` in `network`: [`Profile::lookup_handle`]. Every
    /// record is checked before it is shown; a handle nobody holds is
    /// [`HandleLookup::NotFound`], and an account that withdrew it is
    /// [`LookedUp::Withdrawn`](crate::profile::username::LookedUp::Withdrawn).
    ///
    /// # Errors
    /// [`HandleError::UsernameName`] for a name that breaks a rule of the format (nothing is
    /// queued); [`HandleError::Username`] when the request does not complete.
    ///
    /// [`Profile::lookup_handle`]: crate::Profile::lookup_handle
    pub fn find_username(
        &self,
        network: &NetworkId,
        roles: &NodeRoles,
        typed: &str,
        suffix: HandleSuffix,
    ) -> impl Future<Output = Result<HandleLookup, HandleError>> + Send + use<> {
        match HandleName::normalize(typed) {
            Ok(name) => self.call(|reply| {
                Command::Username(UsernameCommand::Find {
                    network: Slot::new(network.clone()),
                    roles: Slot::new(roles.clone()),
                    name: Slot::new(name),
                    suffix: Slot::new(suffix),
                    reply,
                })
            }),
            Err(refused) => Call::Refused(Some(HandleError::UsernameName(refused))),
        }
    }

    /// Searches the bare name `typed` in `network`: [`Profile::search_handles`]. The node serves
    /// a name key in pages of eight accounts and a key holds at most 32, so the call reads at most
    /// four pages and gives the accounts that verify, newest record per account. An empty list is
    /// a normal result; the list is untrusted and may be incomplete (a full key).
    ///
    /// # Errors
    /// [`HandleError::UsernameName`] for a name that breaks a rule of the format (nothing is
    /// queued); [`HandleError::Username`] when a request does not complete.
    ///
    /// [`Profile::search_handles`]: crate::Profile::search_handles
    pub fn search_usernames(
        &self,
        network: &NetworkId,
        roles: &NodeRoles,
        typed: &str,
    ) -> impl Future<Output = Result<Vec<AccountHandle>, HandleError>> + Send + use<> {
        match HandleName::normalize(typed) {
            Ok(name) => self.call(|reply| {
                Command::Username(UsernameCommand::Search {
                    network: Slot::new(network.clone()),
                    roles: Slot::new(roles.clone()),
                    name: Slot::new(name),
                    reply,
                })
            }),
            Err(refused) => Call::Refused(Some(HandleError::UsernameName(refused))),
        }
    }

    /// Adds the account of a found `entry` as a contact: [`Messenger::add_contact_from_entry`].
    /// The identity record of the account is fetched at the directory node of `roles` and its
    /// keys must hash to the account of the entry, as for a card; the contact is stored
    /// unverified.
    ///
    /// # Errors
    /// [`HandleError::Sdk`] with the error of the messenger: `PeerRecord` for a record that does
    /// not name the account of the entry, `OwnListAsContactList` for the own account,
    /// `OwnDeviceRemoved`, `Transport`. Nothing is stored on an error.
    ///
    /// [`Messenger::add_contact_from_entry`]: crate::Messenger::add_contact_from_entry
    pub fn add_contact_from_entry(
        &self,
        entry: &AccountHandle,
        roles: &NodeRoles,
    ) -> impl Future<Output = Result<AddedContact, HandleError>> + Send + use<> {
        self.call(|reply| {
            Command::Username(UsernameCommand::AddFound {
                entry: Slot::new(entry.clone()),
                roles: Slot::new(roles.clone()),
                reply,
            })
        })
    }
}
