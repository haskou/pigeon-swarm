// SPDX-License-Identifier: AGPL-3.0-only
//! The calls of the handle that edit, publish and read a profile: each queues the command of the
//! same name and gives what the call of the [`Messenger`](crate::Messenger) gives.

use std::future::Future;

use super::{Handle, HandleError, command::Command, wire::Slot};
use crate::{
    AsMessagingTarget, ContactProfileFetch, NodeRoles, OwnDeviceRow, OwnProfile, ProfileEdit,
    PublicProfile, StoredNode, identifiers::AccountId,
};

impl Handle {
    /// The own profile this device signed last, or `None`: [`Messenger::own_profile`].
    ///
    /// [`Messenger::own_profile`]: crate::Messenger::own_profile
    pub fn own_profile(
        &self,
    ) -> impl Future<Output = Result<Option<OwnProfile>, HandleError>> + Send + use<> {
        self.call(|reply| Command::OwnProfile { reply })
    }

    /// The node the account was last published on or reached for its inbox, or `None` when the
    /// profile kept none yet: [`Messenger::stored_node`].
    ///
    /// [`Messenger::stored_node`]: crate::Messenger::stored_node
    pub fn stored_node(
        &self,
    ) -> impl Future<Output = Result<Option<StoredNode>, HandleError>> + Send + use<> {
        self.call(|reply| Command::StoredNode { reply })
    }

    /// The rows of the devices of the own account, one per device key that the held own list or
    /// the observed set shows, in ascending key order: [`Profile::own_device_rows`]. The state of
    /// each row is decided there, never by the caller. Nothing is read from the network, and a
    /// profile that holds no own list has no rows.
    ///
    /// [`Profile::own_device_rows`]: crate::Profile::own_device_rows
    pub fn own_devices(
        &self,
    ) -> impl Future<Output = Result<Vec<OwnDeviceRow>, HandleError>> + Send + use<> {
        self.call(|reply| Command::OwnDevices { reply })
    }

    /// Signs `edit` as the next version of the own profile and publishes it at the directory node
    /// of `roles`: [`Messenger::publish_own_profile`].
    ///
    /// [`Messenger::publish_own_profile`]: crate::Messenger::publish_own_profile
    pub fn publish_own_profile(
        &self,
        roles: &NodeRoles,
        edit: ProfileEdit,
    ) -> impl Future<Output = Result<OwnProfile, HandleError>> + Send + use<> {
        self.call(|reply| Command::PublishOwnProfile {
            roles: Slot::new(roles.clone()),
            edit: Slot::new(edit),
            reply,
        })
    }

    /// Fetches the profile of the contact `target` names and holds it when it verifies:
    /// [`Messenger::fetch_contact_profile`]. `target` is a [`ContactCard`](crate::ContactCard) or
    /// a [`MessagingTarget`](crate::MessagingTarget).
    ///
    /// [`Messenger::fetch_contact_profile`]: crate::Messenger::fetch_contact_profile
    pub fn fetch_contact_profile<T: AsMessagingTarget + ?Sized>(
        &self,
        target: &T,
    ) -> impl Future<Output = Result<ContactProfileFetch, HandleError>> + Send + use<T> {
        self.call(|reply| Command::FetchContactProfile {
            target: Slot::new(target.messaging_target()),
            reply,
        })
    }

    /// The profile held for the contact `account`, verified again: [`Messenger::contact_profile`].
    ///
    /// [`Messenger::contact_profile`]: crate::Messenger::contact_profile
    pub fn contact_profile(
        &self,
        account: &AccountId,
    ) -> impl Future<Output = Result<Option<PublicProfile>, HandleError>> + Send + use<> {
        self.call(|reply| Command::ContactProfile {
            account: Slot::new(*account),
            reply,
        })
    }
}
