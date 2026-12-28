// SPDX-License-Identifier: AGPL-3.0-only
//! The public profiles the profile file keeps: the own one, exactly as signed, and the newest
//! verified one of each contact (ADR 0011 section 2.6.4).
//!
//! The store keeps bytes and a version and verifies nothing (`pigeon_store::public_profiles`).
//! This module verifies the own profile by the rules receivers apply whenever it reads it, and
//! takes the version from the verified bytes; a failure is [`SdkError::OwnRecordInvalid`], local
//! corruption and not a peer's fault. The held profile of a contact is read as a floor
//! ([`Profile::held_contact_profile`], no signature) for the fetch and verified with the pinned
//! keys by the messenger before it is shown.

use pigeon_crypto::{
    account::AccountId,
    identity_records::{AccountKeys, profile::VerifiedProfile},
};
use pigeon_store::{
    account_binding::check_bound,
    contacts::SignedRecord,
    error::{OwnRecordError, StoreError},
    public_profiles::{self, KeptOwnProfile},
};

use crate::{
    error::{RecordCause, SdkError},
    profile::Profile,
};

/// The own profile as kept, verified again, with the exact bytes that were signed.
pub(crate) struct KeptProfile {
    kept: KeptOwnProfile,
    verified: VerifiedProfile,
}

impl KeptProfile {
    /// The record as stored, the `expected` of the next compare-and-swap.
    pub(crate) const fn kept(&self) -> &KeptOwnProfile {
        &self.kept
    }

    /// The profile, verified.
    pub(crate) const fn verified(&self) -> &VerifiedProfile {
        &self.verified
    }
}

impl Profile {
    /// The own profile this device signed last, verified again with `keys` (the own account's), or
    /// `None` when it never signed one. Signed bytes, never to be signed again.
    ///
    /// # Errors
    /// `AccountMismatch`, `OwnProfileMalformed`, [`SdkError::OwnRecordInvalid`].
    pub(crate) fn kept_own_profile(
        &self,
        keys: &AccountKeys,
    ) -> Result<Option<KeptProfile>, SdkError> {
        check_bound(&self.database, keys.account_id())?;
        let Some(kept) = public_profiles::load_own(&self.database)? else {
            return Ok(None);
        };
        let verified = VerifiedProfile::verify(kept.record().bytes(), keys, None)
            .map_err(|error| SdkError::OwnRecordInvalid(RecordCause(error)))?;
        if verified.version() != kept.record().version() {
            return Err(StoreError::OwnRecord(OwnRecordError::OwnProfileMalformed).into());
        }
        Ok(Some(KeptProfile { kept, verified }))
    }

    /// Keeps `new` over the profile `expected` came from (`None`: none kept), in one
    /// compare-and-swap, so a version is never kept with other bytes. Errors: `OwnProfileNotNewer`,
    /// `OwnProfileChanged` (another task changed it; nothing written), the store's.
    pub(crate) fn keep_own_profile(
        &self,
        expected: Option<&KeptProfile>,
        new: &KeptOwnProfile,
    ) -> Result<(), SdkError> {
        public_profiles::replace_own(&self.database, expected.map(KeptProfile::kept), new)?;
        Ok(())
    }

    /// The newest verified profile held for the contact `account_id`: the bytes and the version
    /// they were verified at, read without a signature. Written only after a verification, so it
    /// is the floor a served profile must pass.
    ///
    /// # Errors
    /// `ContactProfileMalformed`, the store's.
    pub(crate) fn held_contact_profile(
        &self,
        account_id: &AccountId,
    ) -> Result<Option<SignedRecord>, SdkError> {
        #[cfg(test)]
        super::directory::contact_rows::read_probe::count_held_profile();
        Ok(public_profiles::load_contact(&self.database, account_id)?)
    }

    /// Holds `new` as the profile of the contact `account_id` over the one `expected` was read
    /// from, in one compare-and-swap. Errors: `ContactProfileNotNewer`, `ContactProfileChanged`
    /// (nothing written), the store's.
    pub(crate) fn hold_contact_profile(
        &self,
        account_id: &AccountId,
        expected: Option<&SignedRecord>,
        new: &SignedRecord,
    ) -> Result<(), SdkError> {
        public_profiles::replace_contact(&self.database, account_id, expected, new)?;
        self.name_changes.tell(account_id);
        Ok(())
    }
}
