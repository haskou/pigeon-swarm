// SPDX-License-Identifier: AGPL-3.0-only
//! The write grants this device holds, looked up to write into the mailbox of a
//! device that gave one (ADR 0021 section 2.5).
//!
//! A grant is stored under the address of the device that sent it: the account
//! and a hash of that device's key (`sender_address`). The lookup takes a
//! [`RemoteDevice`], the active holder of the id in a verified `DeviceList`, so
//! a new holder of a reused device id has another key and another address: the
//! grant of its revoked predecessor is never found for it. The left-over rows of
//! the account are swept before a lookup (`directory/contact_sweep.rs`).

use pigeon_crypto::identity_records::device_list::RemoteDevice;
use pigeon_proto::identity_records::NetworkId;
use pigeon_store::received_grants::{self, ReceivedGrant};

use crate::profile::directory::address::sender_address;
use crate::{error::SdkError, profile::Profile};

impl Profile {
    /// The grant of the mailbox of `device` in `network`, if held. Its write
    /// key signs the `Put` proof and zeroizes on drop. Errors:
    /// `SdkError::Store` for a malformed record or a sealed key that does not
    /// open, never read as "no grant".
    pub(crate) fn held_grant(
        &self,
        device: &RemoteDevice,
        network: &NetworkId,
    ) -> Result<Option<ReceivedGrant>, SdkError> {
        self.sweep_contact(device.account_id())?;
        let address = sender_address(device.account_id(), device.key());
        Ok(self
            .vault
            .received_grant(&self.database, &address, network)?)
    }

    /// Whether this device holds a grant of the mailbox of `device` in
    /// `network`, read from the public header: no write key is opened, so no
    /// secret is in memory. For a decision that only needs presence; a send
    /// reads [`Profile::held_grant`]. Errors: `SdkError::Store` for a malformed
    /// record, never read as "no grant".
    pub(crate) fn holds_grant(
        &self,
        device: &RemoteDevice,
        network: &NetworkId,
    ) -> Result<bool, SdkError> {
        Ok(self.held_grant_version(device, network)?.is_some())
    }

    /// The registration version of the grant this device holds of the mailbox
    /// of `device` in `network`, read from the public header like
    /// [`Profile::holds_grant`]. Errors: `SdkError::Store` for a malformed
    /// record, never read as "no grant".
    pub(crate) fn held_grant_version(
        &self,
        device: &RemoteDevice,
        network: &NetworkId,
    ) -> Result<Option<u64>, SdkError> {
        self.sweep_contact(device.account_id())?;
        let address = sender_address(device.account_id(), device.key());
        Ok(received_grants::held_version(
            &self.database,
            &address,
            network,
        )?)
    }

    /// Test only: runs `store`, which must store exactly one grant, and damages
    /// the sealed key of that record (the last byte before the node field, the tag
    /// of the seal) while its public header stays valid, as a record sealed under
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
        // The sealed key ends the record before the node field (a length byte and the node of
        // `node_for_tests(1)`, which the grants of these tests name).
        let sealed_key_end =
            record.len() - 1 - crate::grant_node::node_for_tests(1).as_bytes().len();
        record[sealed_key_end - 1] ^= 0xFF;
        received_grants::plant_row_for_a_test(&self.database, name, &record).unwrap();
    }
}
