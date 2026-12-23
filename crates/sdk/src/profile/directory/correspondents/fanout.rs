// SPDX-License-Identifier: AGPL-3.0-only
//! The fan-out records of a device (spec section 3.8.10; the layout is
//! `pigeon_store::grant_fanout`): which devices of an account already got the
//! grant-only message of the own mailbox. The activation of a linked device
//! writes them, and so does a change of the grant outside a rotation round
//! ([`Profile::rearm_fanouts_in`]); the other calls read them, mark a device
//! done and delete a record that has nothing left.

use pigeon_crypto::account::ACCOUNT_ID_LEN;
use pigeon_proto::identity_records::NetworkId;
use pigeon_store::{
    correspondents,
    database::Transaction,
    error::StoreError,
    grant_fanout::{self, DoneEntry, FanoutRecord, Pending},
    own_mailboxes,
};

use crate::{contacts::StoredContact, error::SdkError, profile::Profile};

impl Profile {
    /// The fan-out records, ascending by account, and the count of stored
    /// values that did not read canonically (pending, never changed). Errors:
    /// [`SdkError::Store`] for a failure of the database.
    pub(crate) fn pending_fanouts(&self) -> Result<Pending, SdkError> {
        Ok(grant_fanout::list(&self.database)?)
    }

    /// The fan-out record of `account` as it is stored now. Errors: [`SdkError::Store`].
    pub(crate) fn pending_fanout(
        &self,
        account: &[u8; ACCOUNT_ID_LEN],
    ) -> Result<Option<FanoutRecord>, SdkError> {
        Ok(grant_fanout::load(&self.database, account)?)
    }

    /// Records that the grant-only message for `entry` went out, in one
    /// compare-and-swap against `record`, and drops every entry whose device
    /// `contact` no longer lists as active or whose network is no longer
    /// grantable ([`Profile::grantable_networks`]), so the record keeps its
    /// bound. Errors: `Store` (`FanoutChanged`).
    pub(crate) fn mark_fanout_done(
        &self,
        record: &FanoutRecord,
        entry: DoneEntry,
        contact: &StoredContact,
    ) -> Result<FanoutRecord, SdkError> {
        let active: Vec<[u8; 32]> = contact
            .active_holders()
            .iter()
            .map(|holder| holder.key().device_address_hash())
            .collect();
        let grantable = self.grantable_networks(contact.identity_doc_crypto().network_ids())?;
        Ok(grant_fanout::mark_done(
            &self.database,
            record,
            entry,
            |held| active.contains(held.key_hash()) && grantable.contains(held.network()),
        )?)
    }

    /// The networks in which `record` still has a grant-only message to send: this
    /// device has a mailbox there, the correspondent lists it, and an active
    /// device of `contact` whose grant is held is not recorded done. A device
    /// without a grant gets no message of its own: it learns the grant with the
    /// next message to it, or with the answer to its own next intro message. The
    /// grant is only counted ([`Profile::holds_grant`]), never opened.
    pub(crate) fn fanout_outstanding(
        &self,
        record: &FanoutRecord,
        contact: &StoredContact,
    ) -> Result<Vec<NetworkId>, SdkError> {
        let mut outstanding = Vec::new();
        for network in self.grantable_networks(contact.identity_doc_crypto().network_ids())? {
            for device in contact.active_holders() {
                let hash = device.key().device_address_hash();
                if !record.is_done(&hash, &network) && self.holds_grant(&device, &network)? {
                    outstanding.push(network);
                    break;
                }
            }
        }
        Ok(outstanding)
    }

    /// The grant of the own mailbox in `network` changed outside a rotation round: every accepted
    /// correspondent and the other devices of this account are still to be told, written in the
    /// transaction of the change, so that no crash leaves a change that nobody is told. The
    /// accounts are read in it too: a contact deleted before does not come back.
    ///
    /// # Errors
    /// [`StoreError::BackendFault`] and the authentication errors of a row.
    pub(in crate::profile) fn rearm_fanouts_in(
        &self,
        transaction: &Transaction<'_>,
        network: &NetworkId,
    ) -> Result<(), StoreError> {
        let accepted = correspondents::accepted_account_ids_in(transaction)?.accounts;
        for account in accepted.iter().chain([self.account_id()]) {
            grant_fanout::rearm_in(transaction, account.as_bytes(), network)?;
        }
        Ok(())
    }

    /// Records in `record`, the one of the own account, that the device whose key hashes to
    /// `sibling` got the grant of `network`, and drops every entry of a device that is not among
    /// `siblings`, the other active devices, or of a network with no own mailbox. Errors: `Store`
    /// (`FanoutChanged`).
    pub(crate) fn mark_sibling_told(
        &self,
        record: &FanoutRecord,
        sibling: [u8; 32],
        network: &NetworkId,
        siblings: &[[u8; 32]],
    ) -> Result<FanoutRecord, SdkError> {
        let own = own_mailboxes::networks(&self.database)?;
        let entry = DoneEntry::new(sibling, network.clone());
        Ok(grant_fanout::mark_done(
            &self.database,
            record,
            entry,
            |held| siblings.contains(held.key_hash()) && own.contains(held.network()),
        )?)
    }

    /// Whether every one of `siblings` got the grant of every own mailbox, as `record` says.
    /// Errors: `Store`.
    pub(crate) fn siblings_are_told(
        &self,
        record: &FanoutRecord,
        siblings: &[[u8; 32]],
    ) -> Result<bool, SdkError> {
        let own = own_mailboxes::networks(&self.database)?;
        Ok(own
            .iter()
            .all(|network| siblings.iter().all(|key| record.is_done(key, network))))
    }

    /// Deletes `record`, which has nothing left to send. Errors: `Store`
    /// (`FanoutChanged` when the stored bytes moved; nothing is deleted).
    pub(crate) fn finish_fanout(&self, record: &FanoutRecord) -> Result<(), SdkError> {
        Ok(grant_fanout::finish(&self.database, record)?)
    }
}
