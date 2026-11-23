// SPDX-License-Identifier: AGPL-3.0-only
//! Who holds a device id of a contact: the one rule of the contact side, as
//! `Profile::own_holder_in` is for the own account (ADR 0011 section 2.6, rule R4: a session, a grant or a message goes to and
//! comes from the active holder of an id, never to another key that held the id
//! before).
//!
//! The rule is three calls on the verified `DeviceList` of a [`StoredContact`]:
//!
//! - [`StoredContact::holder_of`]: the active holder of an id, or `None`;
//! - [`StoredContact::ensure_holder`]: the holder of the id of a device, when it
//!   is that very key (an id that went to another key is no holder of the
//!   device);
//! - [`StoredContact::active_holders`]: every active holder, ascending by id.
//!
//! [`same_holder`] is the one comparison of two holders of one id, shared by
//! `ensure_holder` and by the pin of a send that keeps its holder across rounds.
//!
//! None of them decides what a missing holder means. A send maps it to
//! `DirectoryError::DeviceNotActive` and a receive to `ReceiveError::NoActiveHolder`
//! at its call site.

use pigeon_crypto::{device::DeviceId, identity_records::device_list::RemoteDevice};

use crate::contacts::StoredContact;

/// Whether `held` and `other` are the same holder of their id: the same
/// account, the same id and the same device key.
#[must_use]
pub(in crate::profile) fn same_holder(held: &RemoteDevice, other: &RemoteDevice) -> bool {
    held == other
}

impl StoredContact {
    /// The active holder of `device_id` in the verified `DeviceList` of this
    /// contact, or `None` when no active key holds the id (revoked, pinned or
    /// never listed).
    #[must_use]
    pub(crate) fn holder_of(&self, device_id: DeviceId) -> Option<RemoteDevice> {
        self.device_list().active_device(device_id)
    }

    /// The holder of the id of `device` in this contact, when it is `device`
    /// itself ([`same_holder`]); `None` when the id has no active holder or its
    /// holder is another key.
    #[must_use]
    pub(crate) fn ensure_holder(&self, device: &RemoteDevice) -> Option<RemoteDevice> {
        self.holder_of(device.device_id())
            .filter(|holder| same_holder(holder, device))
    }

    /// Every active holder of this contact, ascending by device id.
    #[must_use]
    pub(crate) fn active_holders(&self) -> Vec<RemoteDevice> {
        self.device_list()
            .devices()
            .active()
            .into_iter()
            .filter_map(|(device_id, _key)| self.holder_of(device_id))
            .collect()
    }
}

#[cfg(test)]
mod tests;
