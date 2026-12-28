// SPDX-License-Identifier: AGPL-3.0-only
//! The calls of the handle that edit, publish and read a profile: each queues the read or the
//! command of the same name and gives what the call of the [`Messenger`](crate::Messenger) gives.

use std::future::Future;

use super::{
    Handle, HandleError, command::Command, local_read::LocalRead, profile_command::ProfileCommand,
    wire::Slot,
};
use crate::{
    AsMessagingTarget, ContactProfileFetch, NetworkAtNode, NodeRoles, OwnDeviceRow, OwnProfile,
    ProfileEdit, PublicProfile, StoredNode,
    identifiers::{AccountId, NetworkId},
    node_address::KnownNode,
};

impl Handle {
    /// The own profile this device signed last, or `None`: [`Messenger::own_profile`].
    ///
    /// [`Messenger::own_profile`]: crate::Messenger::own_profile
    pub fn own_profile(
        &self,
    ) -> impl Future<Output = Result<Option<OwnProfile>, HandleError>> + Send + use<> {
        self.read(|reply| LocalRead::OwnProfile { reply })
    }

    /// The node of the account, or `None` when the profile kept none yet:
    /// [`Messenger::stored_node`].
    ///
    /// [`Messenger::stored_node`]: crate::Messenger::stored_node
    pub fn stored_node(
        &self,
    ) -> impl Future<Output = Result<Option<StoredNode>, HandleError>> + Send + use<> {
        self.read(|reply| LocalRead::StoredNode { reply })
    }

    /// Keeps `node` as the node of the account, in place of the kept one: [`Messenger::keep_node`].
    /// No node is asked, and a write that failed is an error that leaves the kept node as it was.
    /// The caller keeps only a node whose id a handshake proved.
    ///
    /// [`Messenger::keep_node`]: crate::Messenger::keep_node
    pub fn keep_node(
        &self,
        node: KnownNode,
    ) -> impl Future<Output = Result<(), HandleError>> + Send + use<> {
        self.call(|reply| Command::KeepNode {
            node: Slot::new(node),
            reply,
        })
    }

    /// Asks `node` which networks of the account it serves: [`Profile::networks_at_node`]. A node
    /// that gives no answer is no error: each network then comes back as
    /// [`NetworkStanding::NotKnown`].
    ///
    /// [`Profile::networks_at_node`]: crate::Profile::networks_at_node
    /// [`NetworkStanding::NotKnown`]: crate::NetworkStanding::NotKnown
    pub fn networks_at_node(
        &self,
        node: KnownNode,
    ) -> impl Future<Output = Result<Vec<NetworkAtNode>, HandleError>> + Send + use<> {
        self.call(|reply| Command::NetworksAtNode {
            node: Slot::new(node),
            reply,
        })
    }

    /// The rows of the devices of the own account, one per device key that the held own list or
    /// the observed set shows, in ascending key order: [`Profile::own_device_rows`]. The state of
    /// each row is decided there, never by the caller. A row carries the name the user gave the
    /// device ([`Handle::set_own_device_local_name`]). Nothing is read from the network, and a
    /// profile that holds no own list has no rows.
    ///
    /// [`Profile::own_device_rows`]: crate::Profile::own_device_rows
    pub fn own_devices(
        &self,
    ) -> impl Future<Output = Result<Vec<OwnDeviceRow>, HandleError>> + Send + use<> {
        self.read(|reply| LocalRead::OwnDevices { reply })
    }

    /// Signs `edit` as the next version of the own profile and publishes it at the directory node
    /// of `roles` in `network`: [`Messenger::publish_own_profile`].
    ///
    /// [`Messenger::publish_own_profile`]: crate::Messenger::publish_own_profile
    pub fn publish_own_profile(
        &self,
        network: &NetworkId,
        roles: &NodeRoles,
        edit: ProfileEdit,
    ) -> impl Future<Output = Result<OwnProfile, HandleError>> + Send + use<> {
        self.call(|reply| {
            Command::Profile(ProfileCommand::PublishOwn {
                network: Slot::new(network.clone()),
                roles: Slot::new(roles.clone()),
                edit: Slot::new(edit),
                reply,
            })
        })
    }

    /// Fetches the profile of the contact `target` names in `network` and holds it when it verifies:
    /// [`Messenger::fetch_contact_profile`]. `target` is a [`ContactCard`](crate::ContactCard) or
    /// a [`MessagingTarget`](crate::MessagingTarget).
    ///
    /// [`Messenger::fetch_contact_profile`]: crate::Messenger::fetch_contact_profile
    pub fn fetch_contact_profile<T: AsMessagingTarget + ?Sized>(
        &self,
        network: &NetworkId,
        target: &T,
    ) -> impl Future<Output = Result<ContactProfileFetch, HandleError>> + Send + use<T> {
        self.call(|reply| {
            Command::Profile(ProfileCommand::FetchContact {
                network: Slot::new(network.clone()),
                target: Slot::new(target.messaging_target()),
                reply,
            })
        })
    }

    /// The profile held for the contact `account`, verified again: [`Messenger::contact_profile`].
    ///
    /// [`Messenger::contact_profile`]: crate::Messenger::contact_profile
    pub fn contact_profile(
        &self,
        account: &AccountId,
    ) -> impl Future<Output = Result<Option<PublicProfile>, HandleError>> + Send + use<> {
        self.read(|reply| LocalRead::ContactProfile {
            account: Slot::new(*account),
            reply,
        })
    }
}
