// SPDX-License-Identifier: AGPL-3.0-only
//! The fan-out records of a device (spec section 3.8.10; the layout is
//! `pigeon_store::grant_fanout`): which devices of an account already got the
//! grant-only message of the own mailbox. The activation of a linked device
//! writes them, and so do every change of the grant
//! ([`Profile::rearm_fanouts_in`]) and an answer that a device did not get
//! ([`Profile::rearm_device`]); the other calls read them, mark a device
//! done and delete a record that has nothing left.

use pigeon_core::contacts::trust::SendGate;
use pigeon_crypto::{
    account::{ACCOUNT_ID_LEN, AccountId},
    identity_records::device_list::RemoteDevice,
};
use pigeon_proto::identity_records::NetworkId;
use pigeon_store::{
    contacts, correspondents,
    database::Transaction,
    error::{MailboxError, StoreError},
    grant_fanout::{self, DoneEntry, FanoutRecord, Pending},
    own_mailboxes,
    received_grants::{self, SenderAccountId},
    sessions,
};

use crate::{
    contacts::StoredContact,
    error::SdkError,
    profile::{Profile, UseOfNetwork, directory::trust::send_gate_in},
};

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

    /// Records that the grant-only message to the device whose key hashes to `device` went out in
    /// the network of `used`, in one compare-and-swap against `record`, and drops every entry whose
    /// device `contact` no longer lists as active or whose network is no longer one of
    /// [`Profile::fanout_networks`], so the record keeps its bound. Errors: `NetworkNotInUse` when
    /// that use is over, `Store` (`FanoutChanged`).
    pub(crate) fn mark_fanout_done(
        &self,
        record: &FanoutRecord,
        device: [u8; 32],
        used: &UseOfNetwork,
        contact: &StoredContact,
    ) -> Result<FanoutRecord, SdkError> {
        let active = active_key_hashes(contact);
        let grantable = self.fanout_networks(contact)?;
        let entry = DoneEntry::new(device, used.as_proto().clone());
        self.mark_done(used, record, entry, |held| {
            active.contains(held.key_hash()) && grantable.contains(held.network())
        })
    }

    /// The networks in which the devices of `contact` can be told of the grant: this device has a
    /// mailbox there and the correspondent lists it.
    pub(crate) fn fanout_networks(
        &self,
        contact: &StoredContact,
    ) -> Result<Vec<NetworkId>, SdkError> {
        Ok(self.grantable_networks(contact.identity_doc_crypto().network_ids())?)
    }

    /// The networks of [`Profile::fanout_networks`] in which `record` still has a grant-only
    /// message to send: an active device of `contact` is not recorded done there. A device whose
    /// own grant this device does not hold counts as well: who is told was decided when the record
    /// was written ([`Profile::rearm_fanouts_in`], [`Profile::rearm_device`]).
    pub(crate) fn fanout_outstanding(
        &self,
        record: &FanoutRecord,
        contact: &StoredContact,
    ) -> Result<Vec<NetworkId>, SdkError> {
        let hashes = active_key_hashes(contact);
        let mut networks = self.fanout_networks(contact)?;
        networks.retain(|network| hashes.iter().any(|hash| !record.is_done(hash, network)));
        Ok(networks)
    }

    /// Whether this device holds a write grant of any device of the account `carried`, in any
    /// network, or a grant name of it that does not read: the account is told rather than
    /// left out. Errors: `Store`.
    pub(crate) fn holds_a_grant_or_unreadable_name_of(
        &self,
        carried: &[u8; ACCOUNT_ID_LEN],
    ) -> Result<bool, SdkError> {
        let account = SenderAccountId(*carried);
        Ok(unreadable_counts_as_held(
            received_grants::holds_any_of_account(&self.database, &account),
        )?)
    }

    /// The grant of the own mailbox in `network` changed: every accepted correspondent that may
    /// hold the old one ([`may_hold_own_grant_in`]) and the other devices of this account are
    /// still to be told, written in the transaction of the change, so that no crash leaves a
    /// change that nobody is told. The accounts are read in it too: a contact deleted before does
    /// not come back. A correspondent whose records do not read is passed over and counted in the
    /// log, so it never stops a rotation.
    ///
    /// # Errors
    /// [`StoreError::BackendFault`] and the authentication errors of a row.
    pub(in crate::profile) fn rearm_fanouts_in(
        &self,
        transaction: &Transaction<'_>,
        network: &NetworkId,
    ) -> Result<(), StoreError> {
        let accepted = correspondents::accepted_account_ids_in(transaction)?;
        if accepted.skipped > 0 {
            tracing::warn!(
                count = accepted.skipped,
                "contacts with a damaged record are not told of a new mailbox grant"
            );
        }
        for account in &accepted.accounts {
            if may_hold_own_grant_in(transaction, account)? {
                grant_fanout::rearm_in(transaction, account.as_bytes(), network)?;
            }
        }
        grant_fanout::rearm_in(transaction, self.account_id().as_bytes(), network)
    }

    /// Writes down that `device` is still to be told of the grant of the own mailbox in the network
    /// of `used`, after the answer to a message of it did not go out; the other devices of its
    /// account stay as they are. Whether it was written. Nothing is for a key that is not the
    /// active holder of its id in the held list. The acceptance of the contact and its mark are read
    /// in the transaction: one deleted meanwhile does not come back, and one marked changed is
    /// written nothing.
    ///
    /// # Errors
    /// [`SdkError::PeerRecord`] for a stored contact that no longer verifies;
    /// [`SdkError::NetworkNotInUse`] when that use is over; [`SdkError::Store`].
    pub(in crate::profile) fn rearm_device(
        &self,
        device: &RemoteDevice,
        used: &UseOfNetwork,
    ) -> Result<bool, SdkError> {
        let account = device.account_id();
        let Some(contact) = self.contact_crypto(account)? else {
            return Ok(false);
        };
        if contact.ensure_holder(device).is_none() {
            return Ok(false);
        }
        let networks = self.fanout_networks(&contact)?;
        let done_everywhere = |holder: RemoteDevice| {
            let key_hash = holder.key().device_address_hash();
            let networks = networks.iter().cloned();
            networks.map(move |network| DoneEntry::new(key_hash, network))
        };
        let holders = contact.active_holders().into_iter();
        let others = holders.flat_map(done_everywhere).collect();
        let entry = DoneEntry::new(device.key().device_address_hash(), used.as_proto().clone());
        self.transact(|transaction| {
            self.in_use_in(transaction, used)?;
            let is_clear = matches!(send_gate_in(transaction, account)?, Ok(SendGate::Clear));
            if !is_clear || !correspondents::contains_in(transaction, account)? {
                return Ok(false);
            }
            grant_fanout::rearm_device_in(transaction, account.as_bytes(), &entry, others)?;
            Ok(true)
        })
    }

    /// Records in `record`, the one of the own account, that the device whose key hashes to
    /// `sibling` got the grant of the network of `used`, and drops every entry of a device that is
    /// not among `siblings`, the other active devices, or of a network with no own mailbox.
    /// Errors: `NetworkNotInUse` when that use is over, `Store` (`FanoutChanged`).
    pub(crate) fn mark_sibling_told(
        &self,
        record: &FanoutRecord,
        sibling: [u8; 32],
        used: &UseOfNetwork,
        siblings: &[[u8; 32]],
    ) -> Result<FanoutRecord, SdkError> {
        let own = own_mailboxes::networks(&self.database)?;
        let entry = DoneEntry::new(sibling, used.as_proto().clone());
        self.mark_done(used, record, entry, |held| {
            siblings.contains(held.key_hash()) && own.contains(held.network())
        })
    }

    /// Records `entry` in `record` while the use `used` lasts: a new use of the network makes a new
    /// grant, and a message that went out before it tells nobody of that one.
    fn mark_done(
        &self,
        used: &UseOfNetwork,
        record: &FanoutRecord,
        entry: DoneEntry,
        keep: impl Fn(&DoneEntry) -> bool,
    ) -> Result<FanoutRecord, SdkError> {
        self.transact(|transaction| {
            self.in_use_in(transaction, used)?;
            Ok(grant_fanout::mark_done_in(
                transaction,
                record,
                entry,
                keep,
            )?)
        })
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

/// Whether a device of the accepted correspondent `account` may hold the grant this device gave
/// before a change (ADR 0021 section 2.15): it is still to be told of an earlier one, or this
/// device has a session with it, holds a grant of it, or knows that a device of it was removed. The
/// last one is asked because learning a removal deletes the sessions and the grants of that device,
/// while a device that it linked may hold the grant. Somebody the user only added shows none of
/// them.
fn may_hold_own_grant_in(
    transaction: &Transaction<'_>,
    account: &AccountId,
) -> Result<bool, StoreError> {
    if grant_fanout::is_stored_in(transaction, account.as_bytes())?
        || sessions::account_bytes_in(transaction, account)? > 0
    {
        return Ok(true);
    }
    let sender = SenderAccountId(*account.as_bytes());
    let held = received_grants::holds_any_of_account_in(transaction, &sender);
    Ok(unreadable_counts_as_held(held)?
        || contacts::shows_a_removed_device_in(transaction, account)?)
}

/// The hashes of the active device keys of `contact`, as the entries of a fan-out record name them.
fn active_key_hashes(contact: &StoredContact) -> Vec<[u8; 32]> {
    let holders = contact.active_holders();
    let hash = |holder: &RemoteDevice| holder.key().device_address_hash();
    holders.iter().map(hash).collect()
}

/// `held` with a grant name that does not read as a held grant.
fn unreadable_counts_as_held(held: Result<bool, StoreError>) -> Result<bool, StoreError> {
    match held {
        Err(StoreError::Mailbox(MailboxError::ReceivedGrantMalformed)) => Ok(true),
        other => other,
    }
}
