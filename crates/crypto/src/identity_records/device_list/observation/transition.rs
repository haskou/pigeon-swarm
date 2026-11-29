// SPDX-License-Identifier: AGPL-3.0-only
//! The observation step (ADR 0027 section 2.2): its pure part, from an
//! observed set and a list to the [`ObservedTransition`] the store commits.
//!
//! In order: the list is decoded and its keys and account checked (step 1;
//! the caller applies the format ratchet of ADR 0014 section 2.9 first); the
//! evidence test runs (step 2) and, if the list carries no evidence, the step
//! ends **without verifying any signature**; otherwise both signatures are
//! verified, `XEdDSA` first and ML-DSA-87 only if it passed, for any version
//! (step 3); then the evidence is classified against the fixed anchor and the
//! set joined with the list (step 4, `step`).
//!
//! The first observed set of a profile comes from a **baseline constructor**
//! (ADR 0027 section 2.6), which raises no notice of its own (the activation
//! of a linked device raises those of its activation list) and fixes the
//! anchor written with that set. They and the strict store decode are the
//! only makers of an [`OwnDeviceAnchor`]:
//!
//! | Profile | Observed set | L | T |
//! |---|---|---|---|
//! | Account creation | the first list | the own key's id in it | empty |
//! | Recovery from the seed | the recovery's baseline (the fetched join with its own listing) | the own key's id in it | the keys larger than the own key it revokes |
//! | A newly linked device | the provisioning list, then the activation list observed with the own key as the exempt change | the own key's id in the activation list | the keys larger than the own key the provisioning list revokes (any id), with those the activation list revokes under L, kept only where the set holds them after the activation |
//!
//! T holds only keys that every honest list listing the own key revokes
//! (section 2.6, "Why these lists"); the soundness argument of section 2.4
//! uses no property of T, so these rules decide only which honest lists raise
//! no notice.

use std::collections::BTreeMap;

use pigeon_proto::identity_records::DeviceList;

use super::super::entry::Entry;
use super::super::{DeviceSet, VerifiedDeviceList};
use super::anchor::OwnDeviceAnchor;
use super::error::ObservationError;
use super::intended::{IntendedChange, IntendedDeviceList};
use super::notice::OwnDeviceNotice;
use super::observed_set::{Marks, ObservedSet};
use super::step::{Outcome, Step};
use crate::account::AccountId;
use crate::device::DeviceId;
use crate::device_auth::DeviceAuthPublicKey;
use crate::error::RecordError;
use crate::identity_records::{AccountKeys, RecordCodec, verify_decoded};

mod signed_step;

/// The outcome of one observation step: the observed set before and after,
/// the anchor it was judged against and the anchor after it, the notices to
/// write, the keys newly revoked (the input of the write-key rotation of ADR
/// 0027 section 2.8) and the keys a floor dropped from the set (whose answered
/// notices the store deletes, section 2.10 point 2). Public data.
///
/// **Only the functions of this module make one** (private fields, no other
/// constructor): every store writer of the
/// observed set and the notices takes an `ObservedTransition`, so a path that
/// skips the observation step has nothing to pass (ADR 0027 section 2.2, "A
/// path that skips the step does not compile"). It is not `Clone`: one step,
/// one commit. The store commits it as a compare-and-swap on
/// [`Self::previous`] and [`Self::anchor`] and writes [`Self::observed`] and
/// [`Self::next_anchor`]; a transition whose [`Self::previous`] is empty is a
/// baseline, and its commit writes the anchor with the first observed set.
#[derive(Debug, PartialEq, Eq)]
pub struct ObservedTransition {
    previous: ObservedSet,
    observed: ObservedSet,
    anchor: OwnDeviceAnchor,
    next_anchor: OwnDeviceAnchor,
    notices: Vec<OwnDeviceNotice>,
    newly_revoked: Vec<(DeviceId, DeviceAuthPublicKey)>,
    dropped: Vec<DeviceAuthPublicKey>,
    list_version: u64,
}

impl ObservedTransition {
    /// Observes a received own `DeviceList` (`bytes`, from any path of ADR
    /// 0027 section 2.2: a fetch, an answer of a multi-node fetch, the
    /// `current` of a `STALE`, a reconcile input, a linking or recovery
    /// fetch, any later path) against `observed`, the set this profile holds,
    /// and `anchor`, the own key with its listing id and baseline tombstone
    /// set stored with it. `keys` are the account's keys (the seed's or a
    /// verified `IdentityDoc`'s). A received list has no intended change
    /// (ADR 0027 section 2.3): there is no parameter for one, so no received
    /// path can exempt a change from its notice.
    ///
    /// Any version is observed: newer, equal (a fork), or older than the held
    /// list. With no evidence the result changes nothing and **no signature
    /// was verified**.
    ///
    /// # Errors
    ///
    /// [`ObservationError::WrongAccount`] if `observed` is another account's;
    /// [`ObservationError::InvalidAnchor`] if `anchor` does not match
    /// `observed` (an empty set included: a profile observes only after its
    /// baseline); [`ObservationError::Record`] for a list that does not
    /// decode, has a key that is not canonical, belongs to another account,
    /// or carries evidence and a signature that does not verify. Nothing is
    /// learned on error.
    pub fn observe_received(
        bytes: &[u8],
        keys: &AccountKeys,
        observed: &ObservedSet,
        anchor: &OwnDeviceAnchor,
    ) -> Result<Self, ObservationError> {
        if observed.account_id() != keys.account_id() {
            return Err(ObservationError::WrongAccount);
        }
        let signed = <DeviceList as RecordCodec>::decode(bytes).map_err(RecordError::from)?;
        if signed.fields.account_id != *keys.account_id().as_bytes() {
            return Err(RecordError::WrongAccount.into());
        }
        let received = DeviceSet::from_list(&signed.fields)?;
        anchor.check_against(observed)?;
        let step = Step {
            observed,
            anchor,
            exempt: &IntendedChange::none(),
            version: signed.fields.version,
        };
        let outcome = step.run(&received, || verify_decoded(&signed, keys, None, None))?;
        Ok(Self::of(observed, anchor, outcome, signed.fields.version))
    }

    /// Observes a list whose signatures were already verified on the same
    /// path (ADR 0027 section 2.2 step 3: nothing is verified twice), with no
    /// intended change: every change it carries raises its notice. Prefer
    /// [`Self::observe_received`] for a received list:
    /// [`VerifiedDeviceList::verify`] joins with the held list and, at its
    /// cap, drops the additions it cannot hold, which this step must see. The
    /// list a gated operation keeps with its intended change goes through
    /// [`Self::observe_kept`].
    ///
    /// # Errors
    ///
    /// [`ObservationError::WrongAccount`] if `list` and `observed` belong to
    /// two accounts; [`ObservationError::InvalidAnchor`] as for
    /// [`Self::observe_received`].
    pub fn observe_verified(
        list: &VerifiedDeviceList,
        observed: &ObservedSet,
        anchor: &OwnDeviceAnchor,
    ) -> Result<Self, ObservationError> {
        signed_step::observe_signed(
            (list.account_id(), list.devices(), list.version()),
            observed,
            anchor,
            &IntendedChange::none(),
        )
    }

    /// Observes the list a gated operation keeps (ADR 0027 section 2.3): the
    /// keep joins the observed set with the list it signed, and only the
    /// change that operation intended raises no notice. `kept` carries both,
    /// bound by the signer ([`RecordSigner::device_list_with_intent`]), so the
    /// step runs on the very list the intended change was minted for. Its
    /// signatures are this device's own, made in that call: none is verified
    /// here.
    ///
    /// [`RecordSigner::device_list_with_intent`]: crate::identity_records::RecordSigner::device_list_with_intent
    ///
    /// # Errors
    ///
    /// [`ObservationError::WrongAccount`] if `kept` and `observed` belong to
    /// two accounts; [`ObservationError::InvalidAnchor`] as for
    /// [`Self::observe_received`].
    pub fn observe_kept(
        kept: &IntendedDeviceList,
        observed: &ObservedSet,
        anchor: &OwnDeviceAnchor,
    ) -> Result<Self, ObservationError> {
        signed_step::observe_signed(
            (kept.account_id(), kept.devices(), kept.version()),
            observed,
            anchor,
            kept.intended(),
        )
    }

    /// The transition of one step from `previous`.
    fn of(
        previous: &ObservedSet,
        anchor: &OwnDeviceAnchor,
        outcome: Outcome,
        list_version: u64,
    ) -> Self {
        Self {
            previous: previous.clone(),
            observed: outcome.observed,
            anchor: anchor.clone(),
            next_anchor: outcome.anchor,
            notices: outcome.notices,
            newly_revoked: outcome.newly_revoked,
            dropped: outcome.dropped,
            list_version,
        }
    }

    /// The observed set the step started from: the value the store must
    /// still hold for the commit to happen (empty for a baseline: no set
    /// stored yet).
    #[must_use]
    pub const fn previous(&self) -> &ObservedSet {
        &self.previous
    }

    /// The observed set after the step.
    #[must_use]
    pub const fn observed(&self) -> &ObservedSet {
        &self.observed
    }

    /// The anchor the step was judged against: the one the store must hold
    /// with [`Self::previous`], or, for a baseline, the one it writes.
    #[must_use]
    pub const fn anchor(&self) -> &OwnDeviceAnchor {
        &self.anchor
    }

    /// The anchor after the step, stored with [`Self::observed`]: the anchor
    /// judged against with the keys the floor dropped taken out of T (ADR
    /// 0027 section 2.10 point 2); the same anchor for every other step.
    #[must_use]
    pub const fn next_anchor(&self) -> &OwnDeviceAnchor {
        &self.next_anchor
    }

    /// The keys the step dropped from the observed set because a floor
    /// covers them (ADR 0027 section 2.10 point 2), in ascending key order:
    /// the store deletes their answered notices in the same commit.
    #[must_use]
    pub fn dropped(&self) -> &[DeviceAuthPublicKey] {
        &self.dropped
    }

    /// The notices to write: the keyed ones in ascending key order, then the
    /// aggregate `DeviceAddedAndRemoved`, then `ObservationFull`. All of them
    /// belong to one change.
    #[must_use]
    pub fn notices(&self) -> &[OwnDeviceNotice] {
        &self.notices
    }

    /// The keys this step newly revoked in the observed set (listed before,
    /// or absent), in ascending key order, the own key included when it is
    /// one of them: the keys of the rotation start of ADR 0027 section 2.8,
    /// for intended revocations too (trigger (b)).
    #[must_use]
    pub fn newly_revoked(&self) -> &[(DeviceId, DeviceAuthPublicKey)] {
        &self.newly_revoked
    }

    /// The version of the observed list.
    #[must_use]
    pub const fn list_version(&self) -> u64 {
        self.list_version
    }

    /// Whether the step changed nothing: the list carried no evidence.
    #[must_use]
    pub fn changes_nothing(&self) -> bool {
        self.previous == self.observed
    }
}

impl ObservedTransition {
    /// The first observed set of a new account (ADR 0027 section 2.6): the
    /// first list, which lists `own_key`; L is its id there and T is empty.
    /// No notice.
    ///
    /// # Errors
    ///
    /// [`ObservationError::OwnKeyNotListed`] unless `first` lists `own_key`
    /// as not revoked.
    pub fn account_creation(
        first: &VerifiedDeviceList,
        own_key: &DeviceAuthPublicKey,
    ) -> Result<Self, ObservationError> {
        let (observed, listing_id) = starting_set(first, own_key)?;
        let anchor = OwnDeviceAnchor::unchecked(*own_key, listing_id, []).checked(&observed)?;
        Ok(Self::first(observed, anchor, first.version()))
    }

    /// The first observed set of a profile recovered from the seed (ADR 0027
    /// section 2.6): `baseline` is the first verified list the recovery
    /// fetched, joined with its own listing of `own_key` and signed by the
    /// recovery itself (the last list it kept). L is the own key's id there;
    /// T is the keys larger than `own_key` that `baseline` revokes. No
    /// notice (residual R3).
    ///
    /// # Errors
    ///
    /// [`ObservationError::OwnKeyNotListed`] unless `baseline` lists
    /// `own_key` as not revoked.
    pub fn recovery(
        baseline: &VerifiedDeviceList,
        own_key: &DeviceAuthPublicKey,
    ) -> Result<Self, ObservationError> {
        let (observed, listing_id) = starting_set(baseline, own_key)?;
        let tombstones = revoked_larger_than(&entries_of(&observed), own_key, None);
        let anchor =
            OwnDeviceAnchor::unchecked(*own_key, listing_id, tombstones).checked(&observed)?;
        Ok(Self::first(observed, anchor, baseline.version()))
    }

    /// The first observed set of a newly linked device, written at its
    /// activation (ADR 0027 section 2.6; ADR 0025 sections 2.8.2 and 2.8.5):
    /// the set starts as `provisioning`, the list of the provisioning frame,
    /// raising nothing, and then `activation`, the list that lists `own_key`
    /// as the active holder, is observed with `own_key` as the exempt
    /// listing, so a change anyone else made in between raises its notices
    /// here. L is the own key's id in `activation`; T is the keys larger than
    /// `own_key` that `provisioning` revokes (under any id) and those that
    /// `activation` revokes under L, kept only where the set holds them
    /// after the step (a key the set cannot hold, near the cap, is covered by
    /// `ObservationFull` instead), so the anchor always matches the set.
    ///
    /// # Errors
    ///
    /// [`ObservationError::WrongAccount`] if the two lists belong to two
    /// accounts; [`ObservationError::EmptyBaseline`] for a provisioning list
    /// with no entry; [`ObservationError::OwnKeyNotListed`] unless
    /// `activation` lists `own_key` as not revoked and the set has room for
    /// it.
    pub fn activation(
        provisioning: &VerifiedDeviceList,
        activation: &VerifiedDeviceList,
        own_key: &DeviceAuthPublicKey,
    ) -> Result<Self, ObservationError> {
        if provisioning.account_id() != activation.account_id() {
            return Err(ObservationError::WrongAccount);
        }
        let start = set_of(provisioning.account_id(), provisioning.devices())?;
        let received = activation.devices();
        let received_entries: Vec<Entry> = received.entries.values().copied().collect();
        let listing_id = listing_id_in(&received_entries, own_key)?;
        let mut tombstones = revoked_larger_than(&entries_of(&start), own_key, None);
        tombstones.extend(revoked_larger_than(
            &received_entries,
            own_key,
            Some(listing_id),
        ));
        let candidate = OwnDeviceAnchor::unchecked(*own_key, listing_id, tombstones.clone());
        let step = Step {
            observed: &start,
            anchor: &candidate,
            exempt: &IntendedChange::none().listing(own_key),
            version: activation.version(),
        };
        let outcome = step.run(received, || Ok(()))?;
        if outcome.observed.status(own_key).is_none() {
            return Err(ObservationError::OwnKeyNotListed);
        }
        let held: Vec<DeviceAuthPublicKey> = tombstones
            .into_iter()
            .filter(|key| outcome.observed.status(key).is_some())
            .collect();
        let anchor =
            OwnDeviceAnchor::unchecked(*own_key, listing_id, held).checked(&outcome.observed)?;
        let previous = ObservedSet::empty(*provisioning.account_id());
        Ok(Self::of(&previous, &anchor, outcome, activation.version()))
    }

    /// The transition of a baseline that raises nothing.
    fn first(observed: ObservedSet, anchor: OwnDeviceAnchor, list_version: u64) -> Self {
        Self {
            previous: ObservedSet::empty(*observed.account_id()),
            observed,
            next_anchor: anchor.clone(),
            anchor,
            notices: Vec::new(),
            newly_revoked: Vec::new(),
            dropped: Vec::new(),
            list_version,
        }
    }
}

/// The set of `list` with no mark, and the id under which it lists `own_key`
/// as not revoked.
fn starting_set(
    list: &VerifiedDeviceList,
    own_key: &DeviceAuthPublicKey,
) -> Result<(ObservedSet, DeviceId), ObservationError> {
    let entries: Vec<Entry> = list.devices().entries.values().copied().collect();
    let listing_id = listing_id_in(&entries, own_key)?;
    Ok((set_of(list.account_id(), list.devices())?, listing_id))
}

/// The set of the entries of `devices`, with their `added_at`, under its floor
/// and count (a baseline under a floor starts there and raises no aggregate
/// notice, ADR 0027 section 2.6), with no mark and no `ObservationFull`
/// version.
fn set_of(account_id: &AccountId, devices: &DeviceSet) -> Result<ObservedSet, ObservationError> {
    if devices.entries.is_empty() {
        return Err(ObservationError::EmptyBaseline);
    }
    let map: BTreeMap<_, _> = devices.entries.clone();
    Ok(ObservedSet::from_parts(
        *account_id,
        map,
        Marks::default(),
        devices.checkpoint,
        None,
    ))
}

/// The entries of `observed`, in ascending key order.
fn entries_of(observed: &ObservedSet) -> Vec<Entry> {
    observed.entry_map().values().copied().collect()
}

/// The id under which `entries` list `own_key` as not revoked.
fn listing_id_in(
    entries: &[Entry],
    own_key: &DeviceAuthPublicKey,
) -> Result<DeviceId, ObservationError> {
    entries
        .iter()
        .find(|entry| entry.key == *own_key && !entry.is_revoked())
        .map(|entry| entry.device_id)
        .ok_or(ObservationError::OwnKeyNotListed)
}

/// The keys of `entries` larger than `own_key` that are revoked, under
/// `only_under` when it is given, under any id otherwise.
fn revoked_larger_than(
    entries: &[Entry],
    own_key: &DeviceAuthPublicKey,
    only_under: Option<DeviceId>,
) -> Vec<DeviceAuthPublicKey> {
    let own_bytes = own_key.serialize();
    entries
        .iter()
        .filter(|entry| entry.is_revoked() && entry.key.serialize() > own_bytes)
        .filter(|entry| only_under.is_none_or(|device_id| entry.device_id == device_id))
        .map(|entry| entry.key)
        .collect()
}
