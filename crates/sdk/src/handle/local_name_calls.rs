// SPDX-License-Identifier: AGPL-3.0-only
//! The calls of the handle that give a held contact or an own device a name of the user's own and
//! remove it, and the read of the one of a contact (the one of a device is in its row): each queues
//! the read or the command of the same name. Nothing is sent to a node, a contact or another device.

use std::future::Future;

use super::{Handle, HandleError, LocalName, command::Command, local_read::LocalRead, wire::Slot};
use crate::identifiers::{AccountId, DeviceAuthPublicKey};

impl Handle {
    /// Gives the held contact `account` the name `name`, which only this profile keeps: it is
    /// stored in the profile file and never published, signed or sent, and the other devices of
    /// the user and the contact do not learn it. It replaces the name the contact had, and
    /// [`ContactRow::local_name`](crate::ContactRow::local_name) gives it apart from the name
    /// the contact chose. The delete of the contact removes it.
    ///
    /// # Errors
    /// The future gives [`HandleError::Sdk`] with [`SdkError::UnknownContact`] when the profile
    /// holds no contact for `account`, and [`HandleError::Sdk`] with the store error for a
    /// contact record that does not read back or a store failure. Nothing is written then. The
    /// text was checked when `name` was made ([`LocalName::new`]).
    ///
    /// [`SdkError::UnknownContact`]: crate::error::SdkError::UnknownContact
    pub fn set_contact_local_name(
        &self,
        account: &AccountId,
        name: LocalName,
    ) -> impl Future<Output = Result<(), HandleError>> + Send + use<> {
        self.call(|reply| Command::SetContactLocalName {
            account: Slot::new(*account),
            name: Slot::new(Some(name)),
            reply,
        })
    }

    /// Removes the local name of the held contact `account`: the contact is shown by the name it
    /// chose again. A contact with no local name stays as it is.
    ///
    /// # Errors
    /// As [`Handle::set_contact_local_name`].
    pub fn clear_contact_local_name(
        &self,
        account: &AccountId,
    ) -> impl Future<Output = Result<(), HandleError>> + Send + use<> {
        self.call(|reply| Command::SetContactLocalName {
            account: Slot::new(*account),
            name: Slot::new(None),
            reply,
        })
    }

    /// Gives the own device whose key is `key` the name `name`, in place of the one it had. Only
    /// this profile keeps it: it is never published, signed or sent, and the other devices of the
    /// user do not learn it. The name belongs to the key: a device that takes over the id has none,
    /// and a removed device keeps its name while the list shows it.
    /// [`OwnDeviceRow::local_name`](crate::OwnDeviceRow::local_name) gives it.
    ///
    /// # Errors
    /// The future gives [`HandleError::Sdk`] with [`SdkError::UnknownOwnDevice`] for a key that
    /// [`Handle::own_devices`] has no row of, and with the store error for a failure of the store
    /// or an own list that does not read back. Nothing is written then.
    ///
    /// [`SdkError::UnknownOwnDevice`]: crate::error::SdkError::UnknownOwnDevice
    pub fn set_own_device_local_name(
        &self,
        key: &DeviceAuthPublicKey,
        name: LocalName,
    ) -> impl Future<Output = Result<(), HandleError>> + Send + use<> {
        self.call(|reply| Command::SetOwnDeviceLocalName {
            key: Slot::new(*key),
            name: Slot::new(Some(name)),
            reply,
        })
    }

    /// Removes the local name of the own device whose key is `key`. A device with no local name
    /// stays as it is.
    ///
    /// # Errors
    /// As [`Handle::set_own_device_local_name`].
    pub fn clear_own_device_local_name(
        &self,
        key: &DeviceAuthPublicKey,
    ) -> impl Future<Output = Result<(), HandleError>> + Send + use<> {
        self.call(|reply| Command::SetOwnDeviceLocalName {
            key: Slot::new(*key),
            name: Slot::new(None),
            reply,
        })
    }

    /// The local name of the contact `account`, or `None` when the user gave it none or the
    /// profile holds no such contact. The contact list gives the same name in its row.
    ///
    /// # Errors
    /// The future gives [`HandleError::Sdk`] with the store error for a stored name that is not
    /// what the store writes (it is never read as "no name"; setting or clearing the name
    /// replaces it) and for a store failure.
    pub fn contact_local_name(
        &self,
        account: &AccountId,
    ) -> impl Future<Output = Result<Option<LocalName>, HandleError>> + Send + use<> {
        self.read(|reply| LocalRead::ContactLocalName {
            account: Slot::new(*account),
            reply,
        })
    }
}
