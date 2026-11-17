// SPDX-License-Identifier: AGPL-3.0-only
//! The accepted correspondents of ADR 0021 section 2.5: the accounts this
//! device started a conversation with, replied to, or added as a contact. Only
//! their active devices are sent a write grant (`grant_send.rs`); a stranger
//! whose first message was never answered gets none.
//!
//! The set is written only by a user action, through
//! [`Profile::add_correspondent`] and [`Profile::accept_correspondent`]. No
//! send and no receive path writes it (decision D4 of the holder note of
//! PS-502): a received first message makes its sender a contact, never a
//! correspondent. The set is kept by `pigeon_store::correspondents`.
//!
//! The one other reader of the whole set is the linking provisioning
//! ([`Profile::carried_correspondents`]): the existing device hands the set to
//! a device of its own account (ADR 0025 section 2.8.2), and the new device
//! writes it only at activation. The store keeps no listing of the set (a
//! record is named by the hash of its account and never read back as an
//! account), so the carrier asks the question per contact: it is the
//! contacts, filtered by [`pigeon_store::correspondents::contains`].
//!
//! The carrier carries an account only when it has no trust record
//! (`pigeon_store::correspondents::trust`: verified, marked changed or
//! acknowledged). A verified or changed state belongs to the keys this device
//! pinned, and the provisioning carries accounts, never keys: carrying the
//! Verified bit would let the new device pin another key first and show it
//! verified, and carrying the acceptance of a changed account would lend it to
//! whatever key the new device pins first. The new device accepts such a contact
//! again (spec section 3.8.7; ADR 0025 section 2.8.2).

use std::sync::Arc;

use pigeon_core::payload::SizeClass;
use pigeon_crypto::{
    account::{ACCOUNT_ID_LEN, AccountId},
    clock::Clock,
    device::DeviceId,
};
use pigeon_proto::identity_records::NetworkId;
use pigeon_store::{
    contacts,
    correspondents::{self, trust},
    error::{ContactError, StoreError},
};

use super::Profile;
use crate::{
    device_account::DeviceAccount, directory::DirectoryClient, error::SdkError, port::DirectoryNode,
};

impl Profile {
    /// Makes `peer` an accepted correspondent: the user started a conversation
    /// with it, replied to it, or added it as a contact. Adding an account
    /// that already is one changes nothing. Sends nothing.
    ///
    /// # Errors
    /// [`SdkError::Store`]: `CorrespondentMalformed` for a stored record that
    /// is not the one the store writes (it is not overwritten), `Sqlite`.
    pub fn add_correspondent(&self, peer: &AccountId) -> Result<(), SdkError> {
        correspondents::add(&self.database, peer)?;
        Ok(())
    }

    /// Whether `peer` is an accepted correspondent.
    ///
    /// # Errors
    /// [`SdkError::Store`]: `CorrespondentMalformed`, `Sqlite`; a malformed
    /// record is never read as "not a correspondent".
    pub fn is_correspondent(&self, peer: &AccountId) -> Result<bool, SdkError> {
        Ok(correspondents::contains(&self.database, peer)?)
    }

    /// The user accepted the request of `peer` (ADR 0021 section 2.5): makes
    /// it an accepted correspondent, then seals a grant-only message of this
    /// device's mailbox in `network` for each **active** device of the
    /// `DeviceList` the profile holds for it, in the size class `class`. A
    /// standby or revoked device gets none.
    ///
    /// Returns, for each active device id, its blob or why it was not sealed;
    /// one device that fails does not stop the others, and none of them is
    /// delivered here (the `Put` and the intro path are PS-503's). A peer
    /// whose contact the profile does not hold has no device to grant: the list
    /// is empty and the peer is still a correspondent.
    ///
    /// # Errors
    /// [`SdkError::Store`] when the set or the contact cannot be read or
    /// written; [`SdkError::PeerRecord`] for a stored contact that no longer
    /// verifies. The errors of one device's seal are in its entry, as
    /// [`Profile::seal_grant_only_for_device`] returns them.
    pub async fn accept_correspondent<N: DirectoryNode>(
        &self,
        account: &DeviceAccount,
        directory: &mut DirectoryClient<N>,
        peer: &AccountId,
        network: &NetworkId,
        class: SizeClass,
        clock: Arc<dyn Clock>,
    ) -> Result<Vec<(DeviceId, Result<Vec<u8>, SdkError>)>, SdkError> {
        self.add_correspondent(peer)?;
        let Some(read) = self.read_contact(peer)? else {
            return Ok(Vec::new());
        };
        let mut sealed = Vec::new();
        for (device_id, _key) in read.contact.device_list().devices().active() {
            let blob = self
                .seal_grant_only_for_device(
                    account,
                    directory,
                    peer,
                    device_id,
                    network,
                    class,
                    Arc::clone(&clock),
                )
                .await;
            sealed.push((device_id, blob));
        }
        Ok(sealed)
    }

    /// The accepted correspondents the linking provisioning carries (ADR 0025
    /// section 2.8.2, spec section 3.8.7): the accounts this
    /// profile holds a contact of that are accepted correspondents, never this
    /// profile's own account, in ascending order. A contact that is not a
    /// correspondent (a stranger whose first message made it a contact) is
    /// never in the set, and neither is a correspondent without a contact
    /// (this device holds no `DeviceList` to grant it).
    ///
    /// A contact record or a correspondent record that is damaged is not
    /// carried and is counted in [`CarriedCorrespondents::skipped`]: carrying
    /// damage would copy it, and refusing the linking would make the account
    /// impossible to link. So is a correspondent that has a trust record (see
    /// the module documentation) and one whose trust record is damaged: never
    /// silent, because the count reaches the provisioning receipt. Only a
    /// failure of the database stops the read.
    ///
    /// Inside this crate only: the caller of the provisioning cannot name an
    /// account to carry.
    ///
    /// # Errors
    /// [`SdkError::Store`] for a failure of the database.
    pub(crate) fn carried_correspondents(&self) -> Result<CarriedCorrespondents, SdkError> {
        let mut accounts = Vec::new();
        let mut skipped = 0;
        for listed in contacts::stored_account_ids(&self.database)? {
            let Ok(account) = listed else {
                skipped += 1;
                continue;
            };
            if &account == self.account_id() {
                continue;
            }
            match correspondents::contains(&self.database, &account) {
                Ok(true) if self.has_trust_record(&account)? => skipped += 1,
                Ok(true) => accounts.push(*account.as_bytes()),
                Ok(false) => {}
                Err(StoreError::Contact(ContactError::CorrespondentMalformed)) => skipped += 1,
                Err(other) => return Err(other.into()),
            }
        }
        accounts.sort_unstable();
        Ok(CarriedCorrespondents { accounts, skipped })
    }
}

impl Profile {
    /// Whether `account` has a trust record, a damaged one included (it is
    /// never read as the default state). Only a failure of the database is an
    /// error.
    fn has_trust_record(&self, account: &AccountId) -> Result<bool, SdkError> {
        match trust::load(&self.database, account) {
            Ok(record) => Ok(record.is_some()),
            Err(StoreError::Contact(ContactError::TrustMalformed)) => Ok(true),
            Err(other) => Err(other.into()),
        }
    }
}

/// The accepted correspondents for the linking provisioning, and how many
/// contacts could not be read. It holds the user's contact graph, so it has no
/// `Debug`, `Clone`, `Display` or `Serialize`.
pub(crate) struct CarriedCorrespondents {
    /// The accounts, strictly ascending.
    pub(crate) accounts: Vec<[u8; ACCOUNT_ID_LEN]>,
    /// The contacts whose record or correspondent record is damaged: not
    /// carried.
    pub(crate) skipped: usize,
}

#[cfg(test)]
mod tests;
