// SPDX-License-Identifier: AGPL-3.0-only
//! The contacts of the profile (PS-446): read back with their records verified,
//! and replaced by a newer accepted record in one compare-and-swap of the
//! store. The rules that decide are in [`crate::contacts`]; this module only
//! moves the records between them and the database.

use pigeon_crypto::account::AccountId;
use pigeon_store::{contacts, error::StoreError};

use super::Profile;
use crate::{
    contacts::{StoredContact, accept},
    error::SdkError,
};

/// How many times an acceptance reads the contact again after another handle
/// or process wrote it in between. Each round decides again against the
/// record that won, so an older record loses at the second round at the
/// latest; three rounds are far more than two writers of one profile need.
const WRITE_ATTEMPTS: usize = 3;

impl Profile {
    /// The contact stored for `account_id`, with both records verified again,
    /// or `None` when the profile has none. Pass [`StoredContact::pins`] to
    /// `resolve_peer`.
    ///
    /// # Errors
    /// [`SdkError::PeerRecord`] when a stored record no longer verifies;
    /// [`SdkError::Store`] for a record the store cannot read.
    pub fn contact(&self, account_id: &AccountId) -> Result<Option<StoredContact>, SdkError> {
        contacts::load(&self.database, account_id)?
            .map(|record| StoredContact::from_record(account_id, &record))
            .transpose()
    }

    /// Accepts the `IdentityDoc` and `DeviceList` bytes a node served for
    /// `account_id` and stores them as the contact's last accepted records,
    /// replacing the stored ones in one compare-and-swap.
    ///
    /// The bytes are verified here, by the rules of `resolve_peer`: an older
    /// record is refused, the same bytes again are accepted, other bytes at
    /// the stored version are an equivocation. A contact seen for the first
    /// time is pinned to the ML-DSA-65 key of its `IdentityDoc`. A
    /// `DeviceList` older than the stored one is not stored as the contact's
    /// list, but when it is signed by the account and revokes something the
    /// contact does not have revoked, the contact learns the revocation and
    /// keeps the list as a stale list, so the revocation survives a restart
    /// and a newer list that omits it (PS-449); the contact returned keeps its
    /// newest list. Another `DeviceList` signed for the stored version (a
    /// fork) is handled the same way, with one difference: after the
    /// revocation it taught is stored, the call still returns
    /// [`SdkError::PeerEquivocation`] (ADR 0011 section 2.6 point 6.1); read
    /// the contact back with [`Profile::contact`]. A fork that teaches
    /// nothing, or a replayed one, writes nothing. Nothing is written when
    /// either record is refused, so the two never go out of step.
    /// If another handle of the profile wrote the contact in between, the
    /// contact is read again and the decision made again (three rounds at
    /// most).
    ///
    /// # Errors
    /// [`SdkError::PeerRecord`] when a record does not verify or is older than
    /// the stored one (a `DeviceList` only when it revokes nothing new);
    /// [`SdkError::PeerEquivocation`] when a record other than the stored one is
    /// signed for the stored version (also after storing what a fork taught); [`SdkError::Store`] for a stored record
    /// the store cannot read, `ContactStaleListsFull` when the contact would
    /// keep more stale lists than the cap allows (nothing is written), and
    /// `ContactChanged` when the contact kept changing under every attempt.
    pub fn accept_contact(
        &self,
        account_id: &AccountId,
        identity_doc: &[u8],
        device_list: &[u8],
    ) -> Result<StoredContact, SdkError> {
        for _ in 0..WRITE_ATTEMPTS {
            let read = contacts::load(&self.database, account_id)?;
            let held = read
                .as_ref()
                .map(|record| StoredContact::from_record(account_id, record))
                .transpose()?;
            let acceptance = accept(held.as_ref(), account_id, identity_doc, device_list)?;
            let record = acceptance.contact.to_record()?;
            if read.as_ref() != Some(&record) {
                match contacts::replace(&self.database, account_id, read.as_ref(), &record) {
                    Ok(()) => {}
                    Err(StoreError::ContactChanged) => continue,
                    Err(other) => return Err(other.into()),
                }
            }
            // The revocation a fork taught is stored first, then the fork is
            // reported (ADR 0011 section 2.6 point 6.1).
            return match acceptance.equivocation {
                Some(kind) => Err(SdkError::PeerEquivocation { kind }),
                None => Ok(acceptance.contact),
            };
        }
        Err(StoreError::ContactChanged.into())
    }
}

#[cfg(test)]
mod tests;
