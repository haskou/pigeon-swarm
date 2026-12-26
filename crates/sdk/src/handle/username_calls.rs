// SPDX-License-Identifier: AGPL-3.0-only
//! The calls of the handle on usernames: each queues the read or the command of the same name and
//! gives what the call of the library gives. A name the user typed is made canonical here, before
//! anything is queued: a name that breaks a rule of spec 3.6.3 is refused at the call, with the
//! rule it breaks and no character of the name.

use std::future::Future;

use pigeon_core::{
    full_handle::FullHandle,
    handle_publication::{PublicationState, Published},
};
use pigeon_crypto::handle::{index_key::HandleSuffix, name::HandleName};

use super::{
    Handle, HandleError, UsernameStatus,
    call::Call,
    command::{Command, Reply},
    local_read::LocalRead,
    username_command::UsernameCommand,
    wire::{Slot, Wire},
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
        self.with_name(typed, |name, reply| UsernameCommand::Publish {
            network: Slot::new(network.clone()),
            roles: Slot::new(roles.clone()),
            wanted: Slot::new(Published { name, state }),
            reply,
        })
    }

    /// Withdraws the username this device published in `network`: [`Profile::publish_username`]
    /// with the name the store holds, in the state not published. The withdrawal is signed and kept
    /// before the node is dialled, so a call that does not reach the node is finished by the next
    /// one, also by [`Handle::renew_username_if_due`]. The entry stays readable as a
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
    /// queued); [`HandleError::NoUsername`] when no username is published, or the one that a node
    /// may still hold is being withdrawn or was published by another device since; as
    /// [`Handle::publish_username`], with `RenameTooSoon` and `RenameIncomplete`. An earlier
    /// name was withdrawn, by this rename or before it, and the entry of the new name was refused
    /// under a key. `held` names the keys under which a node may hold the new name: with none, the
    /// person can choose any name at once; with one, the 24 hours of the rename limit have started.
    /// The sdk never publishes the earlier name again by itself.
    pub fn rename_username(
        &self,
        network: &NetworkId,
        roles: &NodeRoles,
        typed: &str,
    ) -> impl Future<Output = Result<UsernameOutcome, HandleError>> + Send + use<> {
        self.with_name(typed, |name, reply| UsernameCommand::Rename {
            network: Slot::new(network.clone()),
            roles: Slot::new(roles.clone()),
            name: Slot::new(name),
            reply,
        })
    }

    /// Renews the username this device published in `network` when it is due: the oldest entry a
    /// node holds is at least `renew_after_days` old ([`Profile::renew_username_if_due`]). The
    /// front end runs it now and then (a day apart is enough); a name that is not due, or no
    /// name, gives [`UsernameOutcome::Unchanged`] and dials no node. A device renews the name its
    /// own record holds; one that never published the name gets `Unchanged`. The entries of the
    /// name are replaced under every key the person wants, never under one the person withdrew.
    ///
    /// # Errors
    /// [`HandleError::Username`] for what the library refuses (a refused key, a request that
    /// did not complete: the next call sends the same bytes) and [`HandleError::Sdk`] with
    /// `OwnDeviceRemoved` for a removed device.
    ///
    /// [`Profile::renew_username_if_due`]: crate::Profile::renew_username_if_due
    pub fn renew_username_if_due(
        &self,
        network: &NetworkId,
        roles: &NodeRoles,
    ) -> impl Future<Output = Result<UsernameOutcome, HandleError>> + Send + use<> {
        self.call(|reply| {
            Command::Username(UsernameCommand::Renew {
                network: Slot::new(network.clone()),
                roles: Slot::new(roles.clone()),
                reply,
            })
        })
    }

    /// The username this device published in `network`, how people may find it, the full username
    /// (`None` while no node may hold it under the full handle), from when it may be renamed and
    /// from when it is renewed, or `None` before the first publication:
    /// [`Profile::own_username`]. Reads the store only; no node is asked and the seed is not
    /// unsealed.
    ///
    /// # Errors
    /// [`HandleError::Sdk`] with `OwnDeviceRemoved` when this device was removed from the account:
    /// no status is given, because a step that the removal stopped would read as one that still
    /// goes on. [`HandleError::Sdk`] with another error
    /// when the store cannot be read, [`HandleError::Username`] when the clock is before 1970, and
    /// [`HandleError::Busy`] or [`HandleError::Closed`] when the read did not run.
    ///
    /// [`Profile::own_username`]: crate::Profile::own_username
    pub fn username_status(
        &self,
        network: &NetworkId,
    ) -> impl Future<Output = Result<Option<UsernameStatus>, HandleError>> + Send + use<> {
        self.read(|reply| LocalRead::UsernameStatus {
            network: Slot::new(network.clone()),
            reply,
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
        self.with_name(typed, |name, reply| {
            find_command(network, roles, name, suffix, reply)
        })
    }

    /// Looks up the full handle a user typed or pasted, `name#SUFFIX`, in `network`: the text is
    /// read by [`FullHandle::parse`] and the lookup is [`Handle::find_username`]. The result shows
    /// every account that holds the handle and picks none; only a
    /// [`LookedUp::Found`](crate::profile::username::LookedUp::Found) entry can be passed to
    /// [`Handle::add_contact_from_entry`], and the contact it makes is unverified.
    ///
    /// # Errors
    /// [`HandleError::FullHandle`] for text that is not a full handle (nothing is queued, no
    /// character of the text is kept); otherwise as [`Handle::find_username`].
    pub fn find_full_handle(
        &self,
        network: &NetworkId,
        roles: &NodeRoles,
        typed: &str,
    ) -> impl Future<Output = Result<HandleLookup, HandleError>> + Send + use<> {
        match FullHandle::parse(typed) {
            Ok(handle) => {
                let (name, suffix) = handle.into_parts();
                self.call(|reply| {
                    Command::Username(find_command(network, roles, name, suffix, reply))
                })
            }
            Err(refused) => Call::Refused(Some(HandleError::FullHandle(refused))),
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
        self.with_name(typed, |name, reply| UsernameCommand::Search {
            network: Slot::new(network.clone()),
            roles: Slot::new(roles.clone()),
            name: Slot::new(name),
            reply,
        })
    }

    /// Adds the account of an `entry` found in `network` as a contact: [`Messenger::add_contact_from_entry`].
    /// The identity record of the account is fetched at the directory node of `roles` and its
    /// keys must hash to the account of the entry, as for a card; the contact is stored
    /// unverified.
    ///
    /// # Errors
    /// [`HandleError::Sdk`] with the error of the messenger: `PeerRecord` for a record that does
    /// not name the account of the entry, `OwnListAsContactList` for the own account,
    /// `OwnDeviceRemoved`, `Transport`, `ChangedIdentityNotAccepted` for an account that is marked
    /// changed and was never accepted. These refusals accept nobody, but the contact can stay
    /// stored with what its records taught. The safety number and the trust state are read after
    /// the account was accepted: `Crypto`, for a number that cannot be derived, and `Store`, for a
    /// trust record that cannot be read, can leave it accepted, so neither says that the contact
    /// was not added. After `ChangedIdentityNotAccepted`,
    /// [`Handle::held_account_of_claim`] with the account bytes of the entry gives the account
    /// whose number the user compares; once it is reconfirmed the same add goes on.
    ///
    /// [`Messenger::add_contact_from_entry`]: crate::Messenger::add_contact_from_entry
    pub fn add_contact_from_entry(
        &self,
        network: &NetworkId,
        entry: &AccountHandle,
        roles: &NodeRoles,
    ) -> impl Future<Output = Result<AddedContact, HandleError>> + Send + use<> {
        self.call(|reply| {
            Command::Username(UsernameCommand::AddFound {
                network: Slot::new(network.clone()),
                entry: Slot::new(entry.clone()),
                roles: Slot::new(roles.clone()),
                reply,
            })
        })
    }

    /// Queues the username command `build` makes from the canonical form of `typed`, or refuses
    /// at the call with the rule the name breaks (nothing is queued, no character of the name is
    /// kept).
    fn with_name<T: Wire>(
        &self,
        typed: &str,
        build: impl FnOnce(HandleName, Reply<T>) -> UsernameCommand,
    ) -> Call<T> {
        match HandleName::normalize(typed) {
            Ok(name) => self.call(|reply| Command::Username(build(name, reply))),
            Err(refused) => Call::Refused(Some(HandleError::UsernameName(refused))),
        }
    }
}

/// The command that looks up `name#suffix`, the one place the lookup of a full handle is built.
fn find_command(
    network: &NetworkId,
    roles: &NodeRoles,
    name: HandleName,
    suffix: HandleSuffix,
    reply: Reply<HandleLookup>,
) -> UsernameCommand {
    UsernameCommand::Find {
        network: Slot::new(network.clone()),
        roles: Slot::new(roles.clone()),
        name: Slot::new(name),
        suffix: Slot::new(suffix),
        reply,
    }
}
