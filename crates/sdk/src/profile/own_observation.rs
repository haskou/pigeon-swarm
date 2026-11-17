// SPDX-License-Identifier: AGPL-3.0-only
//! The own-device notice in the SDK (ADR 0027 sections 2.2 to 2.6 and 2.8;
//! card PS-804): the one place where an own `DeviceList` that reaches this
//! device is observed, and where the notices it raises are stored, reported
//! and answered.
//!
//! # Two writers of the observed set, and only two
//!
//! 1. **A received list** (`Profile::observe_received_own_list`): the raw
//!    bytes of a list that arrived on any path (a fetch, the answer of a
//!    refusal, a reconcile input) go through
//!    `ObservedTransition::observe_received` **before** they are verified or
//!    joined with anything else. `observe_received` decides by the evidence
//!    test whether a signature is verified at all, and it sees the keys a
//!    verify-then-join would drop at the cap of 1 024 keys, so
//!    `ObservationFull` is raised; a list that went through
//!    `VerifiedDeviceList::verify` first has lost them. No received path may
//!    call `observe_verified`.
//! 2. **The keep** (`Profile::keep_records`, through `Profile::observe_kept`):
//!    the list a gated operation signs is stored before its first request
//!    leaves, and in the same transaction the observed set is joined with it
//!    through `ObservedTransition::observe_kept` (its signatures are this
//!    device's own, made by the gated operation that signed it). Only here is
//!    a change exempt from notices, and only the intended change of the
//!    operation (ADR 0027 section 2.3), which the list's signer recorded in
//!    the `IntendedDeviceList` it returned (card PS-829); a keep of a list
//!    signed with no intent goes through `observe_verified` and exempts
//!    nothing. The `Keep` says which operation it is.
//!
//! Both commit the `ObservedTransition` with its notices and the rotation
//! mark of ADR 0027 section 2.8 in **one** transaction, and report the notices
//! as an event only after that transaction committed.
//!
//! # Baselines
//!
//! The first observed set of a profile, with the anchor (the own key, its
//! listing id L and the baseline tombstone set T), is written by exactly one
//! of three operations (ADR 0027 section 2.6): the first keep of an account
//! ([`AccountCreation`](crate::identity::AccountCreation)), the confirmation of
//! a recovery's listing (`Profile::confirm_listing`) and the activation of a
//! linked device (`new_device_draft`). While a profile has no anchor nothing is
//! observed: an unconfirmed recovery signs rounds before its baseline exists.
//!
//! # What this module refuses
//!
//! A stored anchor whose own key is not this profile's device key, a stored
//! observed set, anchor, notice or rotation record that does not decode, and a
//! keep that would sign for a **removed** device (ADR 0027 section 2.4) are
//! reported as an own record that does not verify
//! ([`SdkError::OwnRecordInvalid`]) or as [`SdkError::OwnDeviceRemoved`];
//! nothing is skipped or rebuilt.

use std::time::UNIX_EPOCH;

use pigeon_crypto::{
    account::AccountId,
    device_auth::DeviceAuthPublicKey,
    error::RecordError,
    identity_records::{
        AccountKeys,
        device_list::{
            VerifiedDeviceList,
            observation::{
                anchor::OwnDeviceAnchor, error::ObservationError, intended::IntendedDeviceList,
                observed_set::ObservedKeyState, transition::ObservedTransition,
            },
        },
    },
};
use pigeon_platform::clock::{Clock, SystemClock};
use pigeon_store::{
    database::Transaction,
    error::{OwnDeviceError, StoreError},
    offered_keys::OfferedKeys,
    own_device_notices::{self, ChangeId, StoredNotice},
    rotation_mark,
};

pub(crate) use self::baselines::write_activation_baseline;
pub(super) use self::events::EventHub;
pub use self::events::{OwnDeviceEvent, OwnDeviceEvents};
use self::intended_check::check_intended_change;
pub use self::queries::AnswerError;
use super::Profile;
use crate::{error::SdkError, linking::OfferedListing, own_list::RevocationWitness};

mod baselines;
mod events;
mod intended_check;
mod queries;

/// How often a received list is observed again after another commit won the
/// race for the observed set (a concurrent handle of the same profile cannot
/// exist, the single-open lock sees to that; a second attempt only covers a
/// writer inside this process).
const OBSERVATION_ATTEMPTS: usize = 3;

/// What a keep stores and what it means for the observation (ADR 0027 section
/// 2.3): the signed list, and which operation signed it.
///
/// An exemption from the notices exists only inside the
/// [`IntendedDeviceList`] that the signer of a gated operation returns
/// (`RecordSigner::device_list_with_intent`, card PS-829): this module can
/// neither build nor widen one, and only reads it to check that it is the
/// change the keep's own operation may intend.
pub(in crate::profile) enum Keep<'a> {
    /// A list signed with no intended change: every change it carries raises
    /// its notice. The keeps of a recovery's listing rounds, which store a list
    /// before any baseline exists, take this form.
    Plain(&'a [u8]),
    /// Reconcile and the recovery rounds that finish or give up: the join
    /// signed again, with no change of its own except the tombstones of the
    /// offered keys that the failure rule of A9 revokes (ADR 0027 section 2.3).
    Joined(&'a IntendedDeviceList),
    /// The first list of a new account: its baseline observation, with the
    /// own key listed. [`Profile::keep_created_records`] makes it, and it asks
    /// for the witness only account creation holds.
    Creation(&'a [u8]),
    /// Linking step A9: the offered key is listed, which is the intended
    /// change of the operation, with the failure-rule tombstones of earlier
    /// offered keys. Only the witness step four makes carries the key (ADR
    /// 0027 card C2), and the list's signer recorded the same change.
    Offering(&'a OfferedListing, &'a IntendedDeviceList),
    /// A revocation the user confirmed (spec section 3.2): the key of the
    /// witness, which only the spent authorization makes, is revoked, as the
    /// list's signer recorded, with the failure-rule tombstones (ADR 0027
    /// section 2.3, rows "Revoking a device" and "A standby device revoking its
    /// own key").
    Revoking(&'a RevocationWitness, &'a IntendedDeviceList),
    /// The first keep of a recovery from the seed: stored with the
    /// unconfirmed mark, and with no baseline yet (the baseline is written
    /// when the listing is confirmed).
    RecoveryFirst(&'a [u8]),
}

impl Keep<'_> {
    /// The signed list this keep stores.
    pub(in crate::profile) fn bytes(&self) -> &[u8] {
        match self {
            Keep::Plain(bytes) | Keep::Creation(bytes) | Keep::RecoveryFirst(bytes) => bytes,
            Keep::Joined(signed) | Keep::Offering(_, signed) | Keep::Revoking(_, signed) => {
                signed.bytes()
            }
        }
    }

    /// The key this keep offers, if it is an A9 keep.
    pub(in crate::profile) const fn offered(&self) -> Option<&DeviceAuthPublicKey> {
        match self {
            Keep::Offering(offered, _) => Some(offered.key()),
            Keep::Plain(_)
            | Keep::Joined(_)
            | Keep::Revoking(..)
            | Keep::Creation(_)
            | Keep::RecoveryFirst(_) => None,
        }
    }

    /// The list with the change its signer recorded, for a gated keep.
    const fn intended(&self) -> Option<&IntendedDeviceList> {
        match self {
            Keep::Joined(signed) | Keep::Offering(_, signed) | Keep::Revoking(_, signed) => {
                Some(signed)
            }
            Keep::Plain(_) | Keep::Creation(_) | Keep::RecoveryFirst(_) => None,
        }
    }
}

/// What the keep observed: the change id of the notices it raised, for the
/// event after the commit, and the transition the own-records writer must
/// show (`None`: the profile has no baseline yet).
#[derive(Default)]
pub(in crate::profile) struct Kept {
    /// The notices the keep raised, if any.
    pub(in crate::profile) change: Option<ChangeId>,
    /// The observation of the kept list.
    pub(in crate::profile) transition: Option<ObservedTransition>,
}

/// The SDK error for a failure of the store of the notice records: a record
/// that does not decode is an own record that does not verify (ADR 0027
/// sections 2.4 and 2.6), everything else stays a store error.
pub(in crate::profile) fn own_store_error(error: StoreError) -> SdkError {
    match error {
        StoreError::OwnDevice(
            OwnDeviceError::ObservedSetMalformed
            | OwnDeviceError::OwnDeviceNoticesMalformed
            | OwnDeviceError::RotationMarkMalformed,
        ) => SdkError::OwnRecordInvalid(RecordError::InvalidJoinState),
        other => SdkError::Store(other),
    }
}

/// The SDK error for a failed observation of a list this device signed, or of
/// a stored anchor: local state, never a peer.
fn own_record_error(error: ObservationError) -> SdkError {
    match error {
        ObservationError::Record(record) => SdkError::OwnRecordInvalid(record),
        ObservationError::OwnKeyNotListed => SdkError::OwnRecordInvalid(RecordError::UnknownDevice),
        ObservationError::WrongAccount => SdkError::OwnRecordInvalid(RecordError::WrongAccount),
        ObservationError::InvalidObservedSet
        | ObservationError::InvalidAnchor
        | ObservationError::UnknownNoticeKind
        | ObservationError::UnknownAnswerState
        | ObservationError::NoticeKeyMismatch
        | ObservationError::EmptyBaseline => {
            SdkError::OwnRecordInvalid(RecordError::InvalidJoinState)
        }
    }
}

/// The local time of a notice, in Unix seconds: display only, never used for a
/// decision (ADR 0027 section 2.4). A clock before 1970 reads as 0.
pub(crate) fn unix_seconds_now() -> u64 {
    SystemClock
        .now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

impl Profile {
    /// Observes the raw bytes of an own `DeviceList` that arrived on any path
    /// of ADR 0027 section 2.2 (a fetch, the list served after a refusal, a
    /// reconcile input), **before** the caller verifies or joins it.
    ///
    /// A list that does not decode, belongs to another account or carries
    /// evidence under a signature that does not verify teaches nothing and is
    /// not an error here: the caller's own verification reports it as it did
    /// before. A profile with no anchor yet (an unconfirmed recovery) observes
    /// nothing. The notices the step raises are stored, the rotation mark is
    /// joined and, after the commit, the event is queued.
    ///
    /// # Errors
    /// [`SdkError::OwnRecordInvalid`] for a stored observed set, anchor,
    /// notice record or rotation mark that does not decode, and for an anchor
    /// whose own key is not this profile's device key; [`SdkError::Store`]
    /// otherwise.
    pub(crate) fn observe_received_own_list(
        &self,
        account_id: &AccountId,
        keys: &AccountKeys,
        bytes: &[u8],
    ) -> Result<(), SdkError> {
        for _ in 0..OBSERVATION_ATTEMPTS {
            match self.transact(|transaction| {
                self.observe_received_own_list_in(transaction, account_id, keys, bytes)
            }) {
                Ok(change) => {
                    self.report(change);
                    return Ok(());
                }
                Err(SdkError::Store(StoreError::OwnDevice(OwnDeviceError::ObservedSetChanged))) => {
                }
                Err(other) => return Err(other),
            }
        }
        Err(SdkError::Store(OwnDeviceError::ObservedSetChanged.into()))
    }

    /// As [`Profile::observe_received_own_list`], inside `transaction`: the
    /// form for a writer that must observe a received list in the transaction
    /// of its own write (the confirmation of a recovery's listing observes the
    /// served list that confirms it right after the baseline). Returns the
    /// change id of the notices it raised; the caller reports it with
    /// [`Profile::report`] after the commit.
    ///
    /// # Errors
    /// As [`Profile::observe_received_own_list`].
    pub(in crate::profile) fn observe_received_own_list_in(
        &self,
        transaction: &Transaction<'_>,
        account_id: &AccountId,
        keys: &AccountKeys,
        bytes: &[u8],
    ) -> Result<Option<ChangeId>, SdkError> {
        let own_key = self.device.auth_key().public_key()?;
        let observed = own_device_notices::load_observed_set_in(transaction, account_id)
            .map_err(own_store_error)?;
        let Some(anchor) = own_device_notices::load_own_anchor_in(transaction, account_id)
            .map_err(own_store_error)?
        else {
            return Ok(None);
        };
        check_anchor_key(&anchor, &own_key)?;
        let transition = match ObservedTransition::observe_received(bytes, keys, &observed, &anchor)
        {
            Ok(transition) => transition,
            Err(ObservationError::Record(_) | ObservationError::WrongAccount) => {
                return Ok(None);
            }
            Err(other) => return Err(own_record_error(other)),
        };
        let change = own_device_notices::commit_in(transaction, &transition, unix_seconds_now())
            .map_err(own_store_error)?;
        rotation_mark::join_in(transaction, &transition).map_err(own_store_error)?;
        Ok(change)
    }

    /// Joins the observed set with the list a gated operation keeps, inside
    /// the transaction of the keep (ADR 0027 section 2.3), and returns the
    /// change id of the notices it raised, for [`Profile::report`] after the
    /// commit.
    ///
    /// With no anchor only account creation observes (it writes the baseline);
    /// every other keep of a profile without a baseline observes nothing. A
    /// keep for a device whose own key the observed set holds as revoked is
    /// refused: a removed device signs nothing (ADR 0027 section 2.4), except
    /// the keep that revokes its own key while it is still standing.
    pub(in crate::profile) fn observe_kept(
        &self,
        transaction: &Transaction<'_>,
        account_id: &AccountId,
        list: &VerifiedDeviceList,
        (keep, offered_before): (&Keep<'_>, Option<&OfferedKeys>),
    ) -> Result<Kept, SdkError> {
        let own_key = self.device.auth_key().public_key()?;
        let observed = own_device_notices::load_observed_set_in(transaction, account_id)
            .map_err(own_store_error)?;
        let anchor = own_device_notices::load_own_anchor_in(transaction, account_id)
            .map_err(own_store_error)?;
        let transition = match (&anchor, keep) {
            (None, Keep::Creation(_)) => {
                ObservedTransition::account_creation(list, &own_key).map_err(own_record_error)?
            }
            (None, _) => return Ok(Kept::default()),
            (Some(anchor), _) => {
                check_anchor_key(anchor, &own_key)?;
                if observed.status(&own_key).map(|(_, state)| state)
                    == Some(ObservedKeyState::Revoked)
                {
                    return Err(SdkError::OwnDeviceRemoved);
                }
                match keep.intended() {
                    Some(signed) => {
                        check_intended_change(keep, (offered_before, &own_key), signed)?;
                        #[expect(
                            clippy::disallowed_methods,
                            reason = "reviewed site (PS-829): the one observation of a gated keep's carrier, after its intended change is checked and the removed-device refusal"
                        )]
                        let kept = ObservedTransition::observe_kept(signed, &observed, anchor);
                        kept.map_err(own_record_error)?
                    }
                    None => ObservedTransition::observe_verified(list, &observed, anchor)
                        .map_err(own_record_error)?,
                }
            }
        };
        let change = own_device_notices::commit_in(transaction, &transition, unix_seconds_now())
            .map_err(own_store_error)?;
        rotation_mark::join_in(transaction, &transition).map_err(own_store_error)?;
        Ok(Kept {
            change,
            transition: Some(transition),
        })
    }

    /// Queues the event of the notices a commit raised. Called after the
    /// commit, never inside it (ADR 0027 section 2.5). A notice that cannot be
    /// read back stays in the store and is reported at the next unlock.
    pub(in crate::profile) fn report(&self, change: Option<ChangeId>) {
        let Some(change_id) = change else {
            return;
        };
        match own_device_notices::notices(&self.database) {
            Ok(all) => {
                let notices: Vec<StoredNotice> = all
                    .into_iter()
                    .filter(|notice| notice.change_id() == change_id)
                    .collect();
                self.events
                    .emit(OwnDeviceEvent::OwnDeviceListNotice { change_id, notices });
            }
            Err(error) => {
                tracing::warn!(%error, "raised notices could not be read back for the event");
            }
        }
    }

    /// Runs `work` in one transaction whose own errors are [`SdkError`]s: a
    /// store error rolls back as it is, any other error rolls back and is
    /// returned unchanged.
    pub(in crate::profile) fn transact<T>(
        &self,
        work: impl FnOnce(&Transaction<'_>) -> Result<T, SdkError>,
    ) -> Result<T, SdkError> {
        let mut failure = None;
        let outcome = self
            .database
            .transaction(|transaction| match work(transaction) {
                Ok(value) => Ok(value),
                Err(SdkError::Store(error)) => Err(error),
                Err(other) => {
                    failure = Some(other);
                    // Any error rolls the transaction back; the real one is
                    // returned below.
                    Err(StoreError::OwnDevice(OwnDeviceError::ObservedSetChanged))
                }
            });
        match (outcome, failure) {
            (_, Some(error)) => Err(error),
            (Ok(value), None) => Ok(value),
            (Err(error), None) => Err(SdkError::Store(error)),
        }
    }
}

/// The anchor stores the own key of its profile: one that names another key is
/// local corruption (SL-PS803-r4 C2-B).
fn check_anchor_key(
    anchor: &OwnDeviceAnchor,
    device_key: &DeviceAuthPublicKey,
) -> Result<(), SdkError> {
    if anchor.own_key() == device_key {
        Ok(())
    } else {
        Err(SdkError::OwnRecordInvalid(RecordError::InvalidKey))
    }
}

#[cfg(test)]
pub(crate) mod tests;
