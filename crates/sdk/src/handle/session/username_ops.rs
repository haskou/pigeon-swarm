// SPDX-License-Identifier: AGPL-3.0-only
//! The commands on usernames (spec 3.6.4 and 3.6.5): each calls the one method of the library it
//! stands for. The publication and the reads are the calls of the [`Profile`](crate::Profile)
//! over the directory node of the roles (`roles.named()`, class N, ADR 0021 section 2.13), with
//! the account of this device, which the thread unseals for the call and never hands out; the
//! add of a contact from an entry is the call of the [`Messenger`](crate::Messenger).
//!
//! A command carries a network, roles, a canonical name and what the user wants, and answers with
//! the typed outcome of the library: no key, signer or account crosses the queue, and an error
//! is the one of the library, which holds none (module `profile::username`).

use pigeon_core::handle_publication::{PublicationState, Published as WantedUsername};
use pigeon_crypto::handle::{index_key::HandleSuffix, name::HandleName};

use super::Session;
use crate::{
    NetworkId, NodeRoles,
    directory::DirectoryClient,
    error::SdkError,
    handle::{
        command::Reply, error::HandleError, interrupts::Care, username_command::UsernameCommand,
        username_status::UsernameStatus, wire::Slot,
    },
    mailbox_vault::MailboxVault as _,
    messenger::AddedContact,
    port::{DirectoryConnector, LinkingConnector, NodeConnector},
    profile::{
        Profile,
        username::{AccountHandle, HandleLookup, UsernameConfig, UsernameOutcome},
    },
};

/// What a publication command asks of the library: the choice of the user as given, the
/// withdrawal of the name the store holds, or the rename of it keeping its state. The last two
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
    /// [`HandleError::NoUsername`] for a rename when no name is published; the store error when the
    /// record cannot be read.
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
                name: last.name,
                state: PublicationState::NotPublished,
            })),
            (Self::Rename(name), Some(last)) if last.state != PublicationState::NotPublished => {
                Ok(Some(WantedUsername {
                    name,
                    state: last.state,
                }))
            }
            _ => Err(HandleError::NoUsername),
        }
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

    /// The reserved names and the clock skew of this client: the standard ones of the protocol.
    fn username_config() -> Result<UsernameConfig, HandleError> {
        UsernameConfig::standard().map_err(HandleError::UsernameConfig)
    }

    /// The directory of the node the roles name for class N.
    async fn directory_of(
        connector: &C,
        roles: &NodeRoles,
    ) -> Result<DirectoryClient<<C as DirectoryConnector>::Node>, HandleError> {
        let node = connector
            .connect_directory(roles.named())
            .await
            .map_err(SdkError::from)?;
        Ok(DirectoryClient::new(node))
    }

    /// Makes `network` hold what `wish` asks: [`Profile::publish_username`]. A removed device
    /// signs and sends nothing, and no node is dialled; a withdrawal of a network with no
    /// username, and a rename with no published name, dial none either. Any other refusal of the
    /// library (a reserved name, a rename too soon) or an unchanged choice comes after the dial.
    ///
    /// [`Profile::publish_username`]: crate::Profile::publish_username
    pub(super) async fn publish_username(
        &mut self,
        mode: Care,
        network: Slot<NetworkId>,
        roles: Slot<NodeRoles>,
        wish: Wish,
        mut reply: Reply<UsernameOutcome>,
    ) {
        let (profile, connector) = (self.profile, &self.connector);
        let (network, roles) = (network.into_inner(), roles.into_inner());
        let operation = async {
            let _ = profile.refuse_when_removed()?;
            let Some(wanted) = wish.wanted(profile, &network)? else {
                return Ok(UsernameOutcome::Unchanged);
            };
            let config = Self::username_config()?;
            let account = profile
                .device_account()
                .map_err(|_| SdkError::SeedUnreadable)?;
            let mut directory = Self::directory_of(connector, &roles).await?;
            let published = profile
                .publish_username(
                    account.account(),
                    network.as_proto(),
                    &wanted,
                    &config,
                    &mut directory,
                )
                .await?;
            Ok(published)
        };
        let driven = self.interrupts.drive(mode, &mut reply, operation).await;
        reply.finish(driven);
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
    /// [`Profile::publish_username`] enforces ([`Profile::rename_available_at`]).
    fn read_username_status(
        &self,
        network: &NetworkId,
    ) -> Result<Option<UsernameStatus>, HandleError> {
        let config = Self::username_config()?;
        let Some(own) = self
            .profile
            .own_username(network.as_proto())
            .map_err(SdkError::from)?
        else {
            return Ok(None);
        };
        let rename_at = self.profile.rename_available_at(&own, &config)?;
        Ok(UsernameStatus::of(&own, rename_at))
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
        mut reply: Reply<HandleLookup>,
    ) {
        let (profile, connector) = (self.profile, &self.connector);
        let (network, roles) = (network.into_inner(), roles.into_inner());
        let (name, suffix) = (name.into_inner(), suffix.into_inner());
        let operation = async {
            let config = Self::username_config()?;
            let mut directory = Self::directory_of(connector, &roles).await?;
            let found = profile
                .lookup_handle(network.as_proto(), &name, &suffix, &config, &mut directory)
                .await?;
            Ok(found)
        };
        let driven = self.interrupts.drive(mode, &mut reply, operation).await;
        reply.finish(driven);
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
        mut reply: Reply<Vec<AccountHandle>>,
    ) {
        let (profile, connector) = (self.profile, &self.connector);
        let (network, roles) = (network.into_inner(), roles.into_inner());
        let name = name.into_inner();
        let operation = async {
            let config = Self::username_config()?;
            let mut directory = Self::directory_of(connector, &roles).await?;
            let found = profile
                .search_handles(network.as_proto(), &name, &config, &mut directory)
                .await?;
            Ok(found)
        };
        let driven = self.interrupts.drive(mode, &mut reply, operation).await;
        reply.finish(driven);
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
        reply.conclude(driven);
    }
}
