// SPDX-License-Identifier: AGPL-3.0-only
//! The write grants this device holds, looked up to write into the mailbox of a
//! device that gave one (ADR 0021 section 2.5).
//!
//! A grant is stored under the address of the device that sent it: the account
//! and a hash of that device's key (`sender_address`). The lookup takes a
//! [`RemoteDevice`], the active holder of the id in a verified `DeviceList`, so
//! a new holder of a reused device id has another key and another address: the
//! grant of its revoked predecessor is never found for it.

use pigeon_crypto::identity_records::device_list::RemoteDevice;
use pigeon_proto::identity_records::NetworkId;
use pigeon_store::received_grants::{self, ReceivedGrant};

use crate::profile::directory::address::sender_address;
use crate::{error::SdkError, profile::Profile};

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
        let address = sender_address(device.account_id(), device.key());
        Ok(received_grants::load(
            &self.database,
            &self.root_key,
            &address,
            network,
        )?)
    }

    /// Whether this device holds a grant of the mailbox of `device` in
    /// `network`, read from the public header of the record: no write key is
    /// opened, so no secret is in memory and a record whose sealed key does not
    /// open still counts as held. For a decision that only needs presence (the
    /// fan-out, `Profile::fanout_outstanding`); a send reads
    /// [`Profile::held_grant`].
    ///
    /// # Errors
    /// [`SdkError::Store`] for a record that is not exactly what the store
    /// writes: never read as "no grant".
    pub(crate) fn holds_grant(
        &self,
        device: &RemoteDevice,
        network: &NetworkId,
    ) -> Result<bool, SdkError> {
        let address = sender_address(device.account_id(), device.key());
        Ok(received_grants::held_version(&self.database, &address, network)?.is_some())
    }

    /// Test only: runs `store`, which must store exactly one grant, and damages
    /// the sealed key of that record (the last byte of the record, the tag of
    /// the seal) while its public header stays valid, as a record sealed under
    /// another root key would read.
    #[cfg(test)]
    pub(crate) fn damage_the_grant_stored_by(&self, store: impl FnOnce()) {
        let before = self.database.names_with_prefix("").unwrap();
        store();
        let made: Vec<String> = self
            .database
            .names_with_prefix("")
            .unwrap()
            .into_iter()
            .filter(|name| !before.contains(name))
            .collect();
        let [name] = made.as_slice() else {
            panic!("exactly one record is stored, got {made:?}");
        };
        let mut record = self.database.get(name).unwrap().unwrap();
        *record.last_mut().unwrap() ^= 0xFF;
        self.database.put(name, &record).unwrap();
    }
}
