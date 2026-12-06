// SPDX-License-Identifier: AGPL-3.0-only
//! Doc-dense by design: a small file whose one rule is the carried set.
//!
//! The linking carrier of the accepted correspondents: the existing device
//! hands the set to a device of its own account (ADR 0025 section 2.8.2); the
//! new device writes it only at activation. The store keeps no listing of the
//! set, so the one enumeration (`grantees.rs`) asks per contact.
//!
//! An account is carried only when it has no trust record (verified, marked
//! changed or acknowledged): those states belong to the keys this device
//! pinned, and the provisioning carries accounts, never keys. Carrying the
//! Verified bit would let the new device pin another key first and show it
//! verified, and carrying the acceptance of a changed account would lend it to
//! whatever key it pins first. The new device accepts such a contact again
//! (spec section 3.8.7; ADR 0025 section 2.8.2).

use pigeon_crypto::account::{ACCOUNT_ID_LEN, AccountId};
use pigeon_store::{
    correspondents::trust,
    error::{ContactError, StoreError},
};

use crate::{error::SdkError, profile::Profile};

impl Profile {
    /// The accepted correspondents the linking provisioning carries (ADR 0025
    /// section 2.8.2, spec section 3.8.7): accounts this profile holds a
    /// contact of, never its own. A damaged contact, correspondent or trust
    /// record is counted in [`CarriedCorrespondents::skipped`], never silent:
    /// the count reaches the provisioning receipt. Errors: [`SdkError::Store`].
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
            Ok(read) => Ok(read.is_stored()),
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
    /// The accounts carried, strictly ascending, and the count of contacts not
    /// carried: a damaged contact or correspondent record, and a correspondent
    /// with a trust record (verified, changed, acknowledged or damaged). The
    /// plan in `linking/wire/grants.rs` adds the ones the message has no room
    /// for.
    pub(crate) skipped: usize,
}
