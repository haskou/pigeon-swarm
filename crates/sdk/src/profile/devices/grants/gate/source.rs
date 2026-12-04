// SPDX-License-Identifier: AGPL-3.0-only
//! The source of a device-bound message as the grant gate reads it: the facts
//! rows G1 and G2 need beyond the grant (`gate.rs`).

use pigeon_crypto::identity_records::device_list::RemoteDevice;
use pigeon_proto::identity_records::NetworkId;

use crate::contacts::StoredContact;

/// Where a device-bound message came from, as the receive path knows it: the
/// facts G1 and G2 need beyond the grant.
pub(in crate::profile) struct GrantSource<'a> {
    /// The active holder of the claimed device id in the `DeviceList` the
    /// profile held before this message; `None` for a sender it did not hold.
    pub(in crate::profile) held_holder: Option<&'a RemoteDevice>,
    /// The device the message was opened on.
    pub(in crate::profile) sender: &'a RemoteDevice,
    /// The networks the sender's verified `IdentityDoc` lists.
    pub(in crate::profile) sender_networks: &'a [NetworkId],
}

impl<'a> GrantSource<'a> {
    /// The source of a message from `sender`, whose verified `IdentityDoc` is
    /// the one of `contact`; `held_holder` as the field says.
    pub(in crate::profile) fn of(
        held_holder: Option<&'a RemoteDevice>,
        sender: &'a RemoteDevice,
        contact: &'a StoredContact,
    ) -> Self {
        Self {
            held_holder,
            sender,
            sender_networks: contact.identity_doc_crypto().network_ids(),
        }
    }
}
