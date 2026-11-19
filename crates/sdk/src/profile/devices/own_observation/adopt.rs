// SPDX-License-Identifier: AGPL-3.0-only
//! The held own list adopts a served newer superset (spec section 3.10.4 point
//! 4, "An owner device adopts and never joins"; ADR 0027 sections 2.1 and 2.2
//! step 4; card PS-1309).
//!
//! A list a node served for the own account reaches the observed set, which only
//! denies. It reaches the held list (the `DeviceList` of the own records) only
//! here, and only on a **learning exit** (`ServedDeviceList::observe_to_learn`:
//! the re-check, the fetch of a send to a sibling, the one fetch a refused
//! sibling message triggers). A list attached to a message and the lists of a
//! publication, linking or recovery never adopt.
//!
//! **One verification per answer.** The served bytes are verified once
//! ([`VerifiedOwnList::verify`], `XEdDSA` then ML-DSA-87) before the transaction
//! and outside the retry loop: a lost swap does not verify again. A failed
//! verification changes nothing else: the observation of the same bytes
//! commits as it always did, the held list stays and the served flag stays
//! unset.
//!
//! **The rule**, inside the transaction of the observation, cheap checks first:
//!
//! 1. the profile has an anchor (the observation produced a transition);
//! 2. own records are held and their listing is confirmed;
//! 3. no offered key is held (no linking is in flight or unsettled);
//! 4. the own key is not revoked in the observed set after this transition;
//! 5. the served version is above the held one;
//! 6. the held list joined with the served one is the served one (no kept key
//!    is missing, none is less revoked, none sits under a larger id);
//! 7. the served list lists the own key as the active holder of the listing id
//!    of the anchor;
//! 8. the list verified (the verification before the transaction; without it
//!    nothing is adopted);
//! 9. the own records are replaced by a compare-and-swap that shows the
//!    transition of this very list ([`Observed::List`]).
//!
//! The `IdentityDoc` is never replaced. The notices, the rotation mark and the
//! deletes of the rows of the keys the list revokes ran in the same
//! transaction. A lost swap (`ObservedSetChanged`, `OwnRecordsChanged`) retries
//! the whole transaction; any other error is returned and nothing is lost
//! silently.

use pigeon_core::own_list::VerifiedOwnList;
use pigeon_crypto::{
    account::AccountId,
    identity_records::{
        AccountKeys,
        device_list::{
            DeviceStatus,
            observation::{observed_set::ObservedKeyState, transition::ObservedTransition},
        },
    },
};
use pigeon_store::{
    contacts::SignedRecord,
    database::Transaction,
    error::{OwnDeviceError, OwnRecordError, StoreError},
    offered_keys,
    own_device_notices::ChangeId,
    own_records::{self, Observed, OwnRecords},
};

use super::OBSERVATION_ATTEMPTS;
use crate::{
    error::SdkError,
    profile::{Profile, devices::own_records::PublishedRecords},
};

/// Whether `error` is a compare-and-swap another writer won: the observation
/// is read again and decided again.
const fn lost_swap(error: &SdkError) -> bool {
    matches!(
        error,
        SdkError::Store(
            StoreError::OwnDevice(OwnDeviceError::ObservedSetChanged)
                | StoreError::OwnRecord(OwnRecordError::OwnRecordsChanged)
        )
    )
}

impl Profile {
    /// Observes the raw bytes of an own `DeviceList` that a node served on a
    /// learning exit, as [`Profile::observe_received_own_list`], and adopts it
    /// into the held own list when the rule of the module documentation allows
    /// it. Sets the served flag of this open when the list verified.
    ///
    /// # Errors
    /// As [`Profile::observe_received_own_list`]; [`SdkError::Store`] for a
    /// failure of the replacement other than a lost swap, and
    /// [`SdkError::OwnRecordInvalid`] for held records that no longer verify.
    pub(crate) fn observe_served_own_list(
        &self,
        account_id: &AccountId,
        keys: &AccountKeys,
        bytes: &[u8],
    ) -> Result<(), SdkError> {
        let served = VerifiedOwnList::verify(bytes.to_vec(), keys).ok();
        self.observe_attempts(account_id, keys, (bytes, served.as_ref()))?;
        if served.is_some() {
            self.lists_fetched.mark_served();
        }
        Ok(())
    }

    /// The observation of `bytes`, and the adoption of `served` when given,
    /// in up to [`OBSERVATION_ATTEMPTS`] transactions; the change of the
    /// notices is reported after the commit.
    pub(super) fn observe_attempts(
        &self,
        account_id: &AccountId,
        keys: &AccountKeys,
        (bytes, served): (&[u8], Option<&VerifiedOwnList>),
    ) -> Result<(), SdkError> {
        for _ in 0..OBSERVATION_ATTEMPTS {
            match self.transact(|transaction| {
                self.observe_and_adopt_in(transaction, account_id, keys, (bytes, served))
            }) {
                Ok(change) => {
                    self.report(change);
                    return Ok(());
                }
                Err(error) if lost_swap(&error) => {}
                Err(other) => return Err(other),
            }
        }
        Err(SdkError::Store(OwnDeviceError::ObservedSetChanged.into()))
    }

    /// One transaction: the observation, then the adoption on its transition.
    fn observe_and_adopt_in(
        &self,
        transaction: &Transaction<'_>,
        account_id: &AccountId,
        keys: &AccountKeys,
        (bytes, served): (&[u8], Option<&VerifiedOwnList>),
    ) -> Result<Option<ChangeId>, SdkError> {
        let observed = self.observe_received_own_list_in(transaction, account_id, keys, bytes)?;
        if let (Some(served), Some(transition)) = (served, observed.transition.as_ref()) {
            self.adopt_in(transaction, account_id, served, transition)?;
        }
        Ok(observed.change)
    }

    /// Steps 2 to 9 of the rule; `Ok(false)` when the list is not adopted.
    fn adopt_in(
        &self,
        transaction: &Transaction<'_>,
        account_id: &AccountId,
        served: &VerifiedOwnList,
        transition: &ObservedTransition,
    ) -> Result<bool, SdkError> {
        let Some(held) = own_records::load(&self.database)? else {
            return Ok(false);
        };
        if held.listing_unconfirmed() {
            return Ok(false);
        }
        if !offered_keys::load(&self.database)?
            .unwrap_or_default()
            .is_empty()
        {
            return Ok(false);
        }
        let own_key = transition.anchor().own_key();
        let own_key_revoked = transition
            .observed()
            .status(own_key)
            .is_some_and(|(_, state)| state == ObservedKeyState::Revoked);
        if own_key_revoked || served.version() <= held.device_list().version() {
            return Ok(false);
        }
        let kept = PublishedRecords::from_record(account_id, &held)?;
        let is_superset = kept
            .device_list()
            .devices()
            .merge(served.devices())
            .is_ok_and(|joined| joined == *served.devices());
        let listing_id = transition.anchor().listing_id();
        if !is_superset
            || served.devices().status(own_key) != Some(DeviceStatus::Active(listing_id))
        {
            return Ok(false);
        }
        #[cfg(test)]
        run_before_adoption_swap()?;
        let list = SignedRecord::new(served.version(), served.bytes().to_vec())?;
        let adopted = OwnRecords::new(held.identity_doc().clone(), list);
        own_records::replace_in(
            transaction,
            Some(&held),
            &adopted,
            Observed::List(transition),
        )?;
        Ok(true)
    }
}

#[cfg(test)]
type SwapHook = Box<dyn FnMut() -> Result<(), StoreError>>;

#[cfg(test)]
thread_local! {
    /// What runs inside the transaction of an adoption right before the
    /// compare-and-swap of the own records: a test makes it fail the way a lost
    /// swap or a store failure would.
    static BEFORE_ADOPTION_SWAP: std::cell::RefCell<Option<SwapHook>> =
        const { std::cell::RefCell::new(None) };
}

/// Clears the hook of [`set_before_adoption_swap`] when dropped.
#[cfg(test)]
#[must_use = "the hook is cleared as soon as the guard is dropped"]
pub(in crate::profile) struct BeforeAdoptionSwap;

#[cfg(test)]
impl Drop for BeforeAdoptionSwap {
    fn drop(&mut self) {
        BEFORE_ADOPTION_SWAP.set(None);
    }
}

/// Sets the hook that runs before the swap of every adoption of this test
/// thread until the returned guard is dropped; an error it returns rolls the
/// transaction back.
#[cfg(test)]
pub(in crate::profile) fn set_before_adoption_swap(
    hook: impl FnMut() -> Result<(), StoreError> + 'static,
) -> BeforeAdoptionSwap {
    BEFORE_ADOPTION_SWAP.set(Some(Box::new(hook)));
    BeforeAdoptionSwap
}

#[cfg(test)]
fn run_before_adoption_swap() -> Result<(), StoreError> {
    let Some(mut hook) = BEFORE_ADOPTION_SWAP.take() else {
        return Ok(());
    };
    let result = hook();
    BEFORE_ADOPTION_SWAP.with_borrow_mut(|slot| {
        if slot.is_none() {
            *slot = Some(hook);
        }
    });
    result
}
