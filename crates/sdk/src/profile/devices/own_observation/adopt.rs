// SPDX-License-Identifier: AGPL-3.0-only
//! The held own list adopts a served newer superset (spec section 3.10.4 point
//! 4, "An owner device adopts and never joins"; ADR 0027 sections 2.1 and 2.2).
//!
//! A served list reaches the observed set, which only denies; it reaches the
//! held list only here, and only on a learning exit (`observe_to_learn`: the
//! re-check, the fetch of a send to a sibling, the fetch a refused sibling
//! message triggers). The rule is row D17 (spec section 3.2.1): this module
//! loads the store facts, runs the cheap checks first and replaces the records
//! by a compare-and-swap; the facts of the two lists are the one function
//! [`pigeon_core::own_list::adoption::decide`]. The bytes are verified once,
//! outside the retry loop. At most [`SWAP_ROUNDS`] attempts, retried
//! only on a lost local swap: a node chooses the content of an answer, never
//! how often this runs. Held records that no longer verify fail with
//! [`SdkError::OwnRecordInvalid`]. The `IdentityDoc` is never replaced.

use pigeon_core::own_list::{
    VerifiedOwnList,
    adoption::{AdoptionVerdict, ThisDevice, decide},
};
use pigeon_crypto::{
    account::AccountId,
    identity_records::{AccountKeys, device_list::observation::transition::ObservedTransition},
};
use pigeon_store::{
    contacts::SignedRecord,
    database::Transaction,
    error::{OwnDeviceError, OwnRecordError, StoreError},
    offered_keys,
    own_device_notices::ChangeId,
    own_records::{self, Observed, OwnRecords},
};

use crate::{
    error::{SdkError, StoreCause},
    profile::{Profile, devices::own_records::PublishedRecords, transaction::SWAP_ROUNDS},
};

/// Whether `error` is a compare-and-swap another writer won: the observation
/// is read again and decided again.
const fn lost_swap(error: &SdkError) -> bool {
    matches!(
        error,
        SdkError::Store(StoreCause(
            StoreError::OwnDevice(OwnDeviceError::ObservedSetChanged)
                | StoreError::OwnRecord(OwnRecordError::OwnRecordsChanged)
        ))
    )
}

impl Profile {
    /// Observes the raw bytes of an own `DeviceList` a node served on a
    /// learning exit, as [`Profile::observe_received_own_list`], and adopts it
    /// into the held list when the module rule allows. Sets the served flag of
    /// this open when the list verified. Errors: those of the observe call,
    /// `Store`, `OwnRecordInvalid`.
    pub(crate) fn observe_served_own_list(
        &self,
        account_id: &AccountId,
        keys: &AccountKeys,
        bytes: &[u8],
    ) -> Result<(), SdkError> {
        let served = VerifiedOwnList::verify(bytes.to_vec(), keys).ok();
        self.observe_attempts(account_id, keys, bytes, served.as_ref())?;
        if served.is_some() {
            self.lists_fetched.mark_served();
        }
        Ok(())
    }

    /// The observation of `bytes`, and the adoption of `served` when given,
    /// in up to [`SWAP_ROUNDS`] transactions; the change of the
    /// notices is reported after the commit.
    pub(super) fn observe_attempts(
        &self,
        account_id: &AccountId,
        keys: &AccountKeys,
        bytes: &[u8],
        served: Option<&VerifiedOwnList>,
    ) -> Result<(), SdkError> {
        for _ in 0..SWAP_ROUNDS {
            match self.transact(|transaction| {
                self.observe_and_adopt_in(transaction, account_id, keys, bytes, served)
            }) {
                Ok(change) => {
                    self.report(change);
                    return Ok(());
                }
                Err(error) if lost_swap(&error) => {}
                Err(other) => return Err(other),
            }
        }
        Err(SdkError::Store(StoreCause(
            OwnDeviceError::ObservedSetChanged.into(),
        )))
    }

    /// One transaction: the observation, then the adoption on its transition.
    fn observe_and_adopt_in(
        &self,
        transaction: &Transaction<'_>,
        account_id: &AccountId,
        keys: &AccountKeys,
        bytes: &[u8],
        served: Option<&VerifiedOwnList>,
    ) -> Result<Option<ChangeId>, SdkError> {
        let observed = self.observe_received_own_list_in(transaction, account_id, keys, bytes)?;
        if let (Some(served), Some(transition)) = (served, observed.transition.as_ref()) {
            self.adopt_in(transaction, account_id, served, transition)?;
        }
        Ok(observed.change)
    }

    /// The state checks and the replacement of the rule; `Ok(())` without a
    /// replacement when the list is not adopted.
    fn adopt_in(
        &self,
        transaction: &Transaction<'_>,
        account_id: &AccountId,
        served: &VerifiedOwnList,
        transition: &ObservedTransition,
    ) -> Result<(), SdkError> {
        let Some(held) = own_records::load(&self.database)? else {
            return Ok(());
        };
        if !self.state_allows_adoption(&held, transition)? {
            return Ok(());
        }
        let kept = PublishedRecords::from_record(account_id, &held)?;
        let anchor = transition.anchor();
        let this_device = ThisDevice::new(*anchor.own_key(), anchor.listing_id());
        if decide(kept.core_list(), served, &this_device) != AdoptionVerdict::Adopt {
            return Ok(());
        }
        if let Some(failure) = before_adoption_swap() {
            return Err(failure.into());
        }
        let list = SignedRecord::new(served.version(), served.bytes().to_vec())?;
        let adopted = OwnRecords::new(held.identity_doc().clone(), list);
        own_records::replace_in(
            transaction,
            Some(&held),
            &adopted,
            Observed::List(transition),
        )?;
        Ok(())
    }

    /// Steps 2 to 4 of the rule: the facts the store holds, before any
    /// signature is checked.
    fn state_allows_adoption(
        &self,
        held: &OwnRecords,
        transition: &ObservedTransition,
    ) -> Result<bool, SdkError> {
        if held.listing_unconfirmed() {
            return Ok(false);
        }
        if !offered_keys::load(&self.database)?
            .unwrap_or_default()
            .is_empty()
        {
            return Ok(false);
        }
        Ok(!transition
            .observed()
            .is_revoked(transition.anchor().own_key()))
    }
}

#[cfg(test)]
mod swap_hook;
#[cfg(test)]
use self::swap_hook::before_adoption_swap;
#[cfg(test)]
pub(in crate::profile) use self::swap_hook::set_before_adoption_swap;

/// Nothing runs before the swap of an adoption in a product build.
#[cfg(not(test))]
const fn before_adoption_swap() -> Option<StoreError> {
    None
}
