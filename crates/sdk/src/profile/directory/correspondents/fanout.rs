// SPDX-License-Identifier: AGPL-3.0-only
//! The fan-out records of a linked device (spec section 3.8.10; the layout is
//! `pigeon_store::grant_fanout`): which carried correspondent devices already
//! got the one grant-only message of the own mailbox. The records are written
//! by the activation and by nothing else; these calls only read them, mark a
//! device done and delete a record that has nothing left.

use pigeon_store::grant_fanout::{self, DoneEntry, FanoutRecord, Pending};

use crate::{contacts::StoredContact, error::SdkError, profile::Profile};

impl Profile {
    /// The fan-out records, ascending by account, and the count of stored
    /// values that did not read canonically (pending, never changed).
    ///
    /// # Errors
    /// [`SdkError::Store`] for a failure of the database.
    pub(crate) fn pending_fanouts(&self) -> Result<Pending, SdkError> {
        Ok(grant_fanout::list(&self.database)?)
    }

    /// Records that the grant-only message for `entry` went out, in one
    /// compare-and-swap against `record`, and drops every entry whose device
    /// the verified list of `contact` no longer lists as active or whose network
    /// is no longer grantable (an own mailbox the contact lists: the gate's
    /// [`Profile::grantable_networks`], the rule the fan-out sends by), so a
    /// record never outgrows its bound. Returns the record as stored.
    ///
    /// # Errors
    /// [`SdkError::Store`]: `FanoutChanged` when the record moved since it was
    /// read; `Sqlite`.
    pub(crate) fn mark_fanout_done(
        &self,
        record: &FanoutRecord,
        entry: DoneEntry,
        contact: &StoredContact,
    ) -> Result<FanoutRecord, SdkError> {
        let active: Vec<[u8; 32]> = contact
            .device_list()
            .devices()
            .active()
            .iter()
            .map(|(_, key)| key.device_address_hash())
            .collect();
        let grantable = self.grantable_networks(contact.identity_doc().network_ids())?;
        Ok(grant_fanout::mark_done(
            &self.database,
            record,
            entry,
            |held| active.contains(held.key_hash()) && grantable.contains(held.network()),
        )?)
    }

    /// Whether `record` still has a grant-only message to send: an active
    /// device of `contact` of which this device holds a carried grant in a
    /// network where it has a mailbox and the correspondent lists the network,
    /// and that is not recorded done. A device without a carried grant is not
    /// outstanding: it is healed by the intro path (spec section 3.8.11). The
    /// grant is only counted ([`Profile::holds_grant`]), never opened: a held
    /// record whose key does not open is pending, and the send skips it.
    ///
    /// # Errors
    /// [`SdkError::Store`] for a failure of the database or a held record that
    /// is not exactly what the store writes.
    pub(crate) fn fanout_outstanding(
        &self,
        record: &FanoutRecord,
        contact: &StoredContact,
    ) -> Result<bool, SdkError> {
        let grantable = self.grantable_networks(contact.identity_doc().network_ids())?;
        for (device_id, key) in contact.device_list().devices().active() {
            let Some(device) = contact.device_list().active_device(device_id) else {
                continue;
            };
            let hash = key.device_address_hash();
            for network in &grantable {
                if !record.is_done(&hash, network) && self.holds_grant(&device, network)? {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// Deletes `record`, which has nothing left to send (or whose correspondent
    /// is this account).
    ///
    /// # Errors
    /// [`SdkError::Store`]: `FanoutChanged` when the stored value is no longer
    /// the bytes `record` was read as (nothing is deleted); `Sqlite`.
    pub(crate) fn finish_fanout(&self, record: &FanoutRecord) -> Result<(), SdkError> {
        Ok(grant_fanout::finish(&self.database, record)?)
    }
}
