// SPDX-License-Identifier: AGPL-3.0-only
//! The linking carrier of the accepted correspondents: the existing device
//! hands the set to a device of its own account (ADR 0025 section 2.8.2), and
//! the new device writes it only at activation. The store keeps no listing of
//! the set (a record is named by the hash of its account and never read back as
//! an account), so the one enumeration (`grantees.rs`) asks the question per
//! contact: it is the contacts, filtered by
//! [`pigeon_store::correspondents::contains`].
//!
//! The carrier carries an account only when it has no trust record
//! (`pigeon_store::correspondents::trust`: verified, marked changed or
//! acknowledged). A verified or changed state belongs to the keys this device
//! pinned, and the provisioning carries accounts, never keys: carrying the
//! Verified bit would let the new device pin another key first and show it
//! verified, and carrying the acceptance of a changed account would lend it to
//! whatever key the new device pins first. The new device accepts such a contact
//! again (spec section 3.8.7; ADR 0025 section 2.8.2).

use pigeon_crypto::account::{ACCOUNT_ID_LEN, AccountId};
use pigeon_store::{
    correspondents::trust,
    error::{ContactError, StoreError},
};

use crate::{error::SdkError, profile::Profile};

impl Profile {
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
        // The one enumeration of the accounts a grant may go to (`grantees.rs`),
        // with the carrier's own filter: no trust record.
        let grantees = self.grantees()?;
        let mut accounts = Vec::new();
        let mut skipped = grantees.skipped;
        for account in grantees.accounts {
            if self.has_trust_record(&account)? {
                skipped += 1;
            } else {
                accounts.push(*account.as_bytes());
            }
        }
        Ok(CarriedCorrespondents { accounts, skipped })
    }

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
    /// The contacts not carried, each counted once. Two kinds: a contact whose
    /// contact record or correspondent record is damaged (counted by
    /// `grantees()`), and an accepted correspondent that has a trust record,
    /// whether verified, marked as an identity change, acknowledged or damaged.
    /// It does not count the ones the message later has no room for (the plan
    /// in `linking/wire/grants.rs` adds those).
    pub(crate) skipped: usize,
}
