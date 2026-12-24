// SPDX-License-Identifier: AGPL-3.0-only
//! The commands on usernames (spec 3.6.4 and 3.6.5): each calls the one method of the library it
//! stands for. The publication and the reads are the calls of the [`Profile`](crate::Profile)
//! over the directory node of the roles (`roles.named()`, class N, ADR 0021 section 2.13). Only
//! the publication and the renewal sign, so only they unseal the account of this device, for the
//! call, and never hand it out; the find, the search and the status read the store or a node and
//! unseal nothing. The add of a contact from an entry is the call of the
//! [`Messenger`](crate::Messenger).
//!
//! A command carries a network, roles, a canonical name and what the user wants, and answers with
//! the typed outcome of the library: no key, signer or account crosses the queue, and an error
//! is the one of the library, which holds none (module `profile::username`).

use pigeon_core::handle_publication::{PublicationState, Published as WantedUsername};
use pigeon_crypto::handle::{index_key::HandleSuffix, name::HandleName};

use super::{Session, message_request_ops::acceptance_error};
use crate::{
    NetworkId, NodeRoles,
    directory::DirectoryClient,
    error::SdkError,
    handle::{
        command::Reply,
        error::HandleError,
        interrupts::Care,
        username_command::UsernameCommand,
        username_status::UsernameStatus,
        wire::{Slot, Wire},
    },
    mailbox_vault::MailboxVault as _,
    messenger::{AddedContact, Messenger},
    port::{DirectoryConnector, LinkingConnector, NodeConnector},
    profile::{
        Profile,
        username::{AccountHandle, HandleLookup, UsernameConfig, UsernameOutcome},
    },
};

/// What a publication command asks of the library: the choice of the user as given, the
/// withdrawal of the name the store holds, or the rename of it keeping the choice. The last two
/// read the store when they run, on the owner thread, so no other command can change it between.
pub(super) enum Wish {
    Put(WantedUsername),
    Withdraw,
    Rename(HandleName),
}

impl Wish {
    /// What the network is to hold, or `None` when there is nothing to withdraw.
    ///
    /// # Errors
    /// [`HandleError::NoUsername`] for a rename when the person wants no name published; the store
    /// error when the record cannot be read.
    fn wanted(
        self,
        profile: &Profile,
        network: &NetworkId,
    ) -> Result<Option<WantedUsername>, HandleError> {
        let own = match self {
            Self::Put(wanted) => return Ok(Some(wanted)),
            Self::Withdraw | Self::Rename(_) => profile
                .own_username(network.as_proto())
                .map_err(SdkError::from)?,
        };
        let current = own.and_then(|own| own.current().cloned());
        match (self, current) {
            (Self::Withdraw, current) => Ok(current.map(|last| WantedUsername {
                name: last.name().clone(),
                state: PublicationState::NotPublished,
            })),
            (Self::Rename(name), Some(last)) if last.choice() != PublicationState::NotPublished => {
                Ok(Some(WantedUsername {
                    name,
                    state: last.choice(),
                }))
            }
            _ => Err(HandleError::NoUsername),
        }
    }
}

/// What one username operation works with: the profile, the messenger that knows the first check of
/// the own list, the username configuration the handle was spawned with, and the way to the
/// directory node of its roles.
struct UsernameCall<'a, C: NodeConnector + DirectoryConnector> {
    profile: &'a Profile,
    messenger: &'a Messenger<'a, C>,
    usernames: &'a UsernameConfig,
    connector: &'a C,
    roles: NodeRoles,
}

impl<C: NodeConnector + DirectoryConnector> UsernameCall<'_, C> {
    /// Waits for the first check of the own list in `network` and asks again whether this device
    /// was removed, so a removal that the check finds refuses this command before it signs or dials.
    async fn still_in_the_account(&self, network: &NetworkId) -> Result<(), HandleError> {
        self.messenger
            .first_own_check_over(network.as_proto())
            .await;
        let _ = self.profile.refuse_when_removed()?;
        Ok(())
    }

    /// The directory of the node the roles name for class N.
    async fn directory(
        &self,
    ) -> Result<DirectoryClient<<C as DirectoryConnector>::Node>, HandleError> {
        let node = self
            .connector
            .connect_directory(self.roles.named())
            .await
            .map_err(SdkError::from)?;
        Ok(DirectoryClient::new(node))
    }
}

impl<C> Session<'_, '_, C>
where
    C: NodeConnector + DirectoryConnector + LinkingConnector + 'static,
{
    /// Runs one command of the username group.
    pub(super) async fn username(&mut self, mode: Care, command: UsernameCommand) {
        match command {
            UsernameCommand::Publish {
                network,
                roles,
                wanted,
                reply,
            } => {
                self.publish_username(mode, network, roles, Wish::Put(wanted.into_inner()), reply)
                    .await;
            }
            UsernameCommand::Withdraw {
                network,
                roles,
                reply,
            } => {
                self.publish_username(mode, network, roles, Wish::Withdraw, reply)
                    .await;
            }
            UsernameCommand::Rename {
                network,
                roles,
                name,
                reply,
            } => {
                let wish = Wish::Rename(name.into_inner());
                self.publish_username(mode, network, roles, wish, reply)
                    .await;
            }
            UsernameCommand::Renew {
                network,
                roles,
                reply,
            } => self.renew_username(mode, network, roles, reply).await,
            UsernameCommand::Status { network, reply } => {
                self.username_status(network, reply);
            }
            UsernameCommand::Find {
                network,
                roles,
                name,
                suffix,
                reply,
            } => {
                self.find_username(mode, network, roles, name, suffix, reply)
                    .await;
            }
            UsernameCommand::Search {
                network,
                roles,
                name,
                reply,
            } => {
                self.search_usernames(mode, network, roles, name, reply)
                    .await;
            }
            UsernameCommand::AddFound {
                entry,
                roles,
                reply,
            } => self.add_contact_from_entry(mode, entry, roles, reply).await,
        }
    }

    /// Runs `call` over what a username operation uses and answers `reply` with its outcome,
    /// unless `mode` ends it first: the shared shape of the three operations that reach the
    /// directory node of `roles`. The node is dialled by `call`, when it asks for it
    /// ([`UsernameCall::directory`]), so a refusal before the dial costs none.
    async fn drive_username<T>(
        &mut self,
        mode: Care,
        roles: NodeRoles,
        mut reply: Reply<T>,
        call: impl AsyncFnOnce(UsernameCall<'_, C>) -> Result<T, HandleError>,
    ) where
        T: Wire,
    {
        let operation = call(UsernameCall {
            profile: self.profile,
            messenger: self.messenger,
            usernames: &self.usernames,
            connector: &self.connector,
            roles,
        });
        let driven = self.interrupts.drive(mode, &mut reply, operation).await;
        reply.finish(driven);
    }

    /// Makes `network` hold what `wish` asks: [`Profile::publish_username`]. A removed device
    /// signs and sends nothing, and no node is dialled; a withdrawal of a network with no
    /// username, and a rename with no published name, wait for nothing and dial none either. Any
    /// other wish waits for the first check of the own list, and a removal found by it or stored
    /// later stops the command before the next record is signed or sent. What the wish takes back
    /// is signed and kept before the dial ([`Profile::keep_withdrawal`]), so it holds when no node
    /// answers. Any other refusal of the library (a reserved name, a rename too soon) or an
    /// unchanged choice comes after the dial.
    ///
    /// [`Profile::publish_username`]: crate::Profile::publish_username
    pub(super) async fn publish_username(
        &mut self,
        mode: Care,
        network: Slot<NetworkId>,
        roles: Slot<NodeRoles>,
        wish: Wish,
        reply: Reply<UsernameOutcome>,
    ) {
        let (network, roles) = (network.into_inner(), roles.into_inner());
        self.drive_username(mode, roles, reply, async move |call| {
            let _ = call.profile.refuse_when_removed()?;
            let Some(wanted) = wish.wanted(call.profile, &network)? else {
                return Ok(UsernameOutcome::Unchanged);
            };
            call.still_in_the_account(&network).await?;
            let account = call
                .profile
                .device_account()
                .map_err(|_| SdkError::SeedUnreadable)?;
            call.profile.keep_withdrawal(
                account.account(),
                network.as_proto(),
                &wanted,
                call.usernames,
            )?;
            let mut directory = call.directory().await?;
            let published = call
                .profile
                .publish_username(
                    account.account(),
                    network.as_proto(),
                    &wanted,
                    call.usernames,
                    &mut directory,
                )
                .await?;
            Ok(published)
        })
        .await;
    }

    /// Renews the username of `network` when it is due: [`Profile::renew_username_if_due`]. A
    /// removed device signs and sends nothing, and when no step is kept and no renewal is due
    /// (or no name is published) the call waits for nothing and dials no node. One that has
    /// something to send waits for the first check of the own list, and a removal found by it or
    /// stored later stops it before the next record is signed or sent.
    ///
    /// [`Profile::renew_username_if_due`]: crate::Profile::renew_username_if_due
    pub(super) async fn renew_username(
        &mut self,
        mode: Care,
        network: Slot<NetworkId>,
        roles: Slot<NodeRoles>,
        reply: Reply<UsernameOutcome>,
    ) {
        let (network, roles) = (network.into_inner(), roles.into_inner());
        self.drive_username(mode, roles, reply, async move |call| {
            let _ = call.profile.refuse_when_removed()?;
            if !call
                .profile
                .username_renewal_waits(network.as_proto(), call.usernames)?
            {
                return Ok(UsernameOutcome::Unchanged);
            }
            call.still_in_the_account(&network).await?;
            let account = call
                .profile
                .device_account()
                .map_err(|_| SdkError::SeedUnreadable)?;
            let mut directory = call.directory().await?;
            let renewed = call
                .profile
                .renew_username_if_due(
                    account.account(),
                    network.as_proto(),
                    call.usernames,
                    &mut directory,
                )
                .await?;
            Ok(renewed)
        })
        .await;
    }

    /// The view of the username of this device in `network`: reads the store, asks no node.
    pub(super) fn username_status(
        &mut self,
        network: Slot<NetworkId>,
        reply: Reply<Option<UsernameStatus>>,
    ) {
        let network = network.into_inner();
        reply.send(self.read_username_status(&network));
    }

    /// The store record of `network` as a view, with the rename time that
    /// [`Profile::publish_username`] enforces ([`Profile::rename_available_at`]) and the time
    /// from which the name is renewed ([`Profile::renewal_due_at`]). A removed device is told so: a
    /// step that its removal stopped would read as one that still goes on.
    pub(in crate::handle) fn read_username_status(
        &self,
        network: &NetworkId,
    ) -> Result<Option<UsernameStatus>, HandleError> {
        let _ = self.profile.refuse_when_removed()?;
        let Some(own) = self
            .profile
            .own_username(network.as_proto())
            .map_err(SdkError::from)?
        else {
            return Ok(None);
        };
        let rename_at = self.profile.rename_available_at(&own, &self.usernames)?;
        let renewal_at = self.profile.renewal_due_at(&own, &self.usernames)?;
        Ok(UsernameStatus::of(
            &own,
            self.profile.account_id(),
            rename_at,
            renewal_at,
        ))
    }

    /// Looks up `name#suffix`: [`Profile::lookup_handle`].
    ///
    /// [`Profile::lookup_handle`]: crate::Profile::lookup_handle
    pub(super) async fn find_username(
        &mut self,
        mode: Care,
        network: Slot<NetworkId>,
        roles: Slot<NodeRoles>,
        name: Slot<HandleName>,
        suffix: Slot<HandleSuffix>,
        reply: Reply<HandleLookup>,
    ) {
        let (network, roles) = (network.into_inner(), roles.into_inner());
        let (name, suffix) = (name.into_inner(), suffix.into_inner());
        self.drive_username(mode, roles, reply, async move |call| {
            let mut directory = call.directory().await?;
            let found = call
                .profile
                .lookup_handle(
                    network.as_proto(),
                    &name,
                    &suffix,
                    call.usernames,
                    &mut directory,
                )
                .await?;
            Ok(found)
        })
        .await;
    }

    /// Searches `name`: [`Profile::search_handles`].
    ///
    /// [`Profile::search_handles`]: crate::Profile::search_handles
    pub(super) async fn search_usernames(
        &mut self,
        mode: Care,
        network: Slot<NetworkId>,
        roles: Slot<NodeRoles>,
        name: Slot<HandleName>,
        reply: Reply<Vec<AccountHandle>>,
    ) {
        let (network, roles) = (network.into_inner(), roles.into_inner());
        let name = name.into_inner();
        self.drive_username(mode, roles, reply, async move |call| {
            let mut directory = call.directory().await?;
            let found = call
                .profile
                .search_handles(network.as_proto(), &name, call.usernames, &mut directory)
                .await?;
            Ok(found)
        })
        .await;
    }

    /// Adds the account of a found entry as a contact: [`Messenger::add_contact_from_entry`].
    ///
    /// [`Messenger::add_contact_from_entry`]: crate::Messenger::add_contact_from_entry
    pub(super) async fn add_contact_from_entry(
        &mut self,
        mode: Care,
        entry: Slot<AccountHandle>,
        roles: Slot<NodeRoles>,
        mut reply: Reply<AddedContact>,
    ) {
        let (messenger, entry, roles) = (self.messenger, entry.into_inner(), roles.into_inner());
        let driven = self
            .interrupts
            .drive(
                mode,
                &mut reply,
                messenger.add_contact_from_entry(&entry, &roles),
            )
            .await;
        reply.finish(driven.map(|result| result.map_err(acceptance_error)));
    }
}
