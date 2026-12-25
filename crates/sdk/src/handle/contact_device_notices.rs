// SPDX-License-Identifier: AGPL-3.0-only
//! The lines about the devices of a contact through the owned handle (ADR 0028 section 2.9): the
//! list for one contact, the acknowledgement of one line and the wake that tells a front end to
//! list again.
//!
//! The stored notices are the truth, as for the own-device notices: the wake carries no payload,
//! and a front end that misses one finds the change at its next list. A front end keeps one list
//! for each chat and reads it again after every acknowledgement, every failure and every wake.

use std::future::Future;

use tokio::sync::watch;

use super::{Handle, HandleError, command::Command, local_read::LocalRead, wire::Slot};
use crate::{ContactDeviceChange, identifiers::AccountId};

/// Tells a front end that the lines about the devices of some contact changed: list those of the
/// open chat again. Made by [`Handle::contact_device_notice_wake`].
///
/// A wake holds no payload, so it names no contact, and several commits before a read are one
/// wake. It never keeps the owner thread alive: it ends when that thread does.
#[derive(Debug)]
pub struct ContactDeviceNoticeWake {
    receiver: watch::Receiver<()>,
}

impl ContactDeviceNoticeWake {
    /// Waits for the next change of the lines. A new wake is ready at once, so a front end that
    /// takes the wake, lists the lines and then waits misses nothing in between. `None` once the
    /// owner thread ended and the last change was given.
    pub async fn next(&mut self) -> Option<()> {
        self.receiver.changed().await.ok()
    }
}

impl Handle {
    /// The lines about the devices of the contact `account` that the user has not seen, at most one
    /// for each kind and the removed devices first, as
    /// [`Profile::contact_device_changes`](crate::Profile::contact_device_changes) lists them: read
    /// from the profile file, with no node asked. It waits for no command that waits for a node.
    ///
    /// # Errors
    /// The future gives [`HandleError::Sdk`] for a stored record that does not decode: never an
    /// empty list.
    pub fn contact_device_changes(
        &self,
        account: AccountId,
    ) -> impl Future<Output = Result<Vec<ContactDeviceChange>, HandleError>> + Send + use<> {
        self.read(|reply| LocalRead::ContactDeviceChanges {
            account: Slot::new(account),
            reply,
        })
    }

    /// Ends `change`, which this handle listed: the user saw the devices it counts. The line of the
    /// other kind and a change that came after the list stay and are listed again. The line is
    /// taken by value, so after a failure the caller lists the lines again. Keep one list of a
    /// contact and list again after each acknowledgement: a second line of the same kind, listed
    /// before this one was taken back, can end as many unseen changes as it counts without a name.
    ///
    /// # Errors
    /// The future gives [`HandleError::ContactDeviceChange`] for a line that another handle listed,
    /// before any read, and [`HandleError::Sdk`] for a record that does not decode or a store that
    /// fails. Nothing was written then.
    pub fn acknowledge_contact_device_change(
        &self,
        change: ContactDeviceChange,
    ) -> impl Future<Output = Result<(), HandleError>> + Send + use<> {
        self.call(|reply| Command::AcknowledgeContactDeviceChange {
            change: Slot::new(change),
            reply,
        })
    }

    /// A wake that is ready at once and then fires after every commit that raised a notice about a
    /// device of a contact and after every acknowledgement. The caller lists the lines after each
    /// wake.
    #[must_use]
    pub fn contact_device_notice_wake(&self) -> ContactDeviceNoticeWake {
        let mut receiver = self.contact_wake.clone();
        receiver.mark_changed();
        ContactDeviceNoticeWake { receiver }
    }
}
