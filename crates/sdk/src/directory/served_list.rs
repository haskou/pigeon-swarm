// SPDX-License-Identifier: AGPL-3.0-only
//! A `DeviceList` as a node served it, unreadable until one of a closed set of
//! exits names whose list it is (ADR 0027 section 2.2, "Paths that must call
//! the step"; holder SL-HOLD-PS1114, D2).
//!
//! An own list must go through the observation step before it is verified, so
//! a change another device made raises its notice once and is never absorbed
//! silently. The rule is held by the types: the bytes of a [`ServedDeviceList`]
//! are a private field, and they leave only by
//!
//! - X1 [`ServedDeviceList::observe`]: the own list of a profile, through the
//!   step, as an [`ObservedOwnList`];
//! - X1b [`ServedDeviceList::observe_to_learn`]: the same, as a learning exit,
//!   after which the held own list of the profile may adopt it (spec section
//!   3.10.4 point 4; card PS-1309). Only the re-check, the fetch of a send to a
//!   sibling and the one fetch a refused sibling message triggers take it;
//! - X2 [`ServedDeviceList::of_contact`]: the list of another account, refused
//!   for the own one;
//! - X3 [`ServedDeviceList::for_new_device`]: the wait of a new device before
//!   its activation, which has no profile to observe into, only for the account
//!   its accepted provisioning names;
//! - X4 [`ServedDeviceList::for_recovery`]: a recovery before any profile
//!   exists, only for the account the seed derives;
//! - X5 [`ServedDeviceList::is`]: a comparison, no bytes out.
//!
//! Every exit that names an account checks it against the one the fetch asked
//! for, so the list of one account never leaves as another's.

use pigeon_core::account::seed_account_keys;
use pigeon_crypto::{account::AccountId, identity_records::AccountKeys, seed::Seed};

use super::OwnAccount;
use crate::{error::SdkError, linking::AcceptedProvisioning, profile::Profile};

/// The `DeviceList` a node served for the account a fetch asked for, as
/// received. Made only by `DirectoryClient::fetch_device_list`; its bytes
/// leave only by the exits of the module doc.
pub struct ServedDeviceList {
    /// The account the fetch asked for.
    account_id: [u8; 32],
    /// The record as the node served it, unverified.
    bytes: Vec<u8>,
}

/// An own `DeviceList` that went through the observation step of its profile
/// (X1): the one form in which the bytes of a served own list reach a
/// verifier. Made only by `ServedDeviceList::observe` and the crate-private
/// `ServedDeviceList::observe_to_learn`.
pub struct ObservedOwnList {
    /// The record as the node served it, observed and not yet verified.
    bytes: Vec<u8>,
}

impl ObservedOwnList {
    /// The observed bytes, for the verifier that follows.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The observed bytes, for a verifier that takes them by value.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }
}

impl ServedDeviceList {
    /// Wraps what the node served for `account_id`.
    pub(super) const fn served(account_id: [u8; 32], bytes: Vec<u8>) -> Self {
        Self { account_id, bytes }
    }

    /// X1: the own list of `profile`, observed before anything verifies it
    /// (ADR 0027 section 2.2), in this order:
    ///
    /// 1. `account_id` must be the profile's own account and `keys` its keys,
    ///    so the step never runs as a silent no-op under the wrong account;
    /// 2. the observation step runs on the served bytes, whatever account the
    ///    fetch asked for: a list of the own account raises its notice on any
    ///    path that receives it (bytes of another account teach nothing);
    /// 3. a list fetched for another account than `account_id` is refused,
    ///    so its bytes never leave as the own list.
    ///
    /// # Errors
    /// [`SdkError::ObservationOfAnotherAccount`] when `account_id` or `keys`
    /// are not the profile's own; the errors of the observation step;
    /// [`SdkError::ServedListOfAnotherAccount`] when the fetch asked for
    /// another account.
    pub fn observe(
        self,
        profile: &Profile,
        account_id: &AccountId,
        keys: &AccountKeys,
    ) -> Result<ObservedOwnList, SdkError> {
        check_own(profile, account_id, keys)?;
        profile.observe_received_own_list(account_id, keys, &self.bytes)?;
        self.refuse_unless_of(account_id)?;
        Ok(ObservedOwnList { bytes: self.bytes })
    }

    /// X1b: as [`ServedDeviceList::observe`], and the held own list of the
    /// profile adopts the list when the rule of
    /// `Profile::observe_served_own_list` lets it (the list is verified once, the
    /// observation commits whatever the verification says). A list the fetch
    /// asked for another account is only observed, as by X1, and never adopted.
    ///
    /// # Errors
    /// As [`ServedDeviceList::observe`].
    pub(crate) fn observe_to_learn(
        self,
        profile: &Profile,
        account_id: &AccountId,
        keys: &AccountKeys,
    ) -> Result<ObservedOwnList, SdkError> {
        check_own(profile, account_id, keys)?;
        if self.account_id == *account_id.as_bytes() {
            profile.observe_served_own_list(account_id, keys, &self.bytes)?;
        } else {
            profile.observe_received_own_list(account_id, keys, &self.bytes)?;
        }
        self.refuse_unless_of(account_id)?;
        Ok(ObservedOwnList { bytes: self.bytes })
    }

    /// X2: the list of a contact, the account of another party. The own list
    /// never leaves here: it must be observed (X1). `own` is a token only the
    /// own account makes ([`OwnAccount`]), so no caller can name another
    /// account as the own one.
    ///
    /// # Errors
    /// [`SdkError::OwnListAsContactList`] when the fetch asked for `own`.
    pub fn of_contact(self, own: &OwnAccount) -> Result<Vec<u8>, SdkError> {
        if self.account_id == *own.account_id().as_bytes() {
            return Err(SdkError::OwnListAsContactList);
        }
        Ok(self.bytes)
    }

    /// X3: the list a new device waits for before its activation (ADR 0025
    /// section 2.8.5), when no profile anchor exists to observe into; only for
    /// the account its accepted provisioning names.
    ///
    /// # Errors
    /// [`SdkError::ServedListOfAnotherAccount`] when the fetch asked for
    /// another account.
    pub fn for_new_device(self, provisioning: &AcceptedProvisioning) -> Result<Vec<u8>, SdkError> {
        self.refuse_unless_of(provisioning.account_id())?;
        Ok(self.bytes)
    }

    /// X4: the list a recovery reads before any profile exists (spec section
    /// 3.5), when there is no observed set to observe into; only for the
    /// account `seed` derives.
    ///
    /// # Errors
    /// [`SdkError::ServedListOfAnotherAccount`] when the fetch asked for
    /// another account; [`SdkError::Core`] when the seed cannot derive its
    /// keys.
    pub fn for_recovery(self, seed: &Seed) -> Result<Vec<u8>, SdkError> {
        self.refuse_unless_of(seed_account_keys(seed)?.account_id())?;
        Ok(self.bytes)
    }

    /// X5: whether the node served exactly `bytes`. No bytes leave.
    #[must_use]
    pub fn is(&self, bytes: &[u8]) -> bool {
        self.bytes == bytes
    }

    /// Refuses a list fetched for another account than `account_id`.
    fn refuse_unless_of(&self, account_id: &AccountId) -> Result<(), SdkError> {
        if self.account_id != *account_id.as_bytes() {
            return Err(SdkError::ServedListOfAnotherAccount);
        }
        Ok(())
    }
}

/// The account and keys of an observation must be the profile's own, so the
/// step never runs as a silent no-op under the wrong account.
fn check_own(
    profile: &Profile,
    account_id: &AccountId,
    keys: &AccountKeys,
) -> Result<(), SdkError> {
    if account_id != profile.account_id() || keys.account_id() != account_id {
        return Err(SdkError::ObservationOfAnotherAccount);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
