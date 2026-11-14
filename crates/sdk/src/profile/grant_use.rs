// SPDX-License-Identifier: AGPL-3.0-only
//! The write grants this device holds, looked up to write into the mailbox of a
//! device that gave one (ADR 0021 section 2.5).
//!
//! A grant is stored under the address of the device that sent it: the account
//! and a hash of that device's key (`GrantSender::of_device`). The lookup takes a
//! [`RemoteDevice`], the active holder of the id in a verified `DeviceList`, so
//! a new holder of a reused device id has another key and another address: the
//! grant of its revoked predecessor is never found for it.

use pigeon_crypto::identity_records::device_list::RemoteDevice;
use pigeon_proto::identity_records::NetworkId;
use pigeon_store::received_grants::{self, ReceivedGrant, SenderDeviceAddress};

use super::Profile;
use crate::{error::SdkError, linking::GrantSender};

impl Profile {
    /// The grant of the mailbox of `device` in `network`, if this device holds
    /// one. Its write key signs the `Put` proof; it zeroizes on drop and is
    /// never copied out of the returned value.
    ///
    /// # Errors
    /// [`SdkError::Store`] for a record that is not exactly what the store
    /// writes or whose sealed key does not open: never read as "no grant".
    pub(crate) fn held_grant(
        &self,
        device: &RemoteDevice,
        network: &NetworkId,
    ) -> Result<Option<ReceivedGrant>, SdkError> {
        let sender = GrantSender::of_device(device.account_id(), device.key());
        let address = SenderDeviceAddress::parse(&sender.to_address())?;
        Ok(received_grants::load(
            &self.database,
            &self.root_key,
            &address,
            network,
        )?)
    }
}
