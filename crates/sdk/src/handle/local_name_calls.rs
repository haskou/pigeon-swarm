// SPDX-License-Identifier: AGPL-3.0-only
//! The calls of the handle that give a held contact a name of the user's own, remove it and read
//! it: each queues the read or the command of the same name. Nothing is sent to a node or to the
//! contact.

use std::future::Future;

use super::{
    Handle, HandleError, LocalContactName, command::Command, local_read::LocalRead, wire::Slot,
};
use crate::identifiers::AccountId;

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
    /// text was checked when `name` was made ([`LocalContactName::new`]).
    ///
    /// [`SdkError::UnknownContact`]: crate::error::SdkError::UnknownContact
    pub fn set_contact_local_name(
        &self,
        account: &AccountId,
        name: LocalContactName,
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
    ) -> impl Future<Output = Result<Option<LocalContactName>, HandleError>> + Send + use<> {
        self.read(|reply| LocalRead::ContactLocalName {
            account: Slot::new(*account),
            reply,
        })
    }
}
