// SPDX-License-Identifier: AGPL-3.0-only
//! The own-device notice in the SDK (ADR 0027 sections 2.2 to 2.6 and 2.8): the
//! one place where an own `DeviceList` that reaches this device is observed,
//! and where its notices are stored, reported and answered.
//!
//! Two writers of the observed set, and only two. A received list goes through
//! `ObservedTransition::observe_received` before it is verified or joined,
//! since a verify-then-join would drop keys at the cap of 1 024. A learning
//! exit verifies the list it was served first, with no held list and so with no
//! join, and observes the `VerifiedOwnList` that proves it; no other received
//! path may call `observe_verified`. The keep (`Profile::keep_byte_records`
//! for a list of bytes, `Profile::keep_signed_records` for a list a gated
//! operation signed) joins the list before its first request leaves; only a
//! signed keep has a change exempt from notices, and only the intended change
//! its signer recorded (ADR 0027 section 2.3). Both commit the transition, its
//! notices and the rotation mark in one transaction and report the event after
//! the commit. The anchor is written by one of three operations (section 2.6);
//! with none, nothing is observed. Undecodable records and a keep for a removed
//! device are refused.
#![deny(clippy::wildcard_enum_match_arm)] // state table (spec 3.2.1): list every variant, no `_`

use pigeon_core::own_list::VerifiedOwnList;
use pigeon_crypto::{
    account::AccountId,
    device_auth::DeviceAuthPublicKey,
    error::RecordError,
    identity_records::{
        AccountKeys,
        device_list::{
            VerifiedDeviceList,
            observation::{
                anchor::OwnDeviceAnchor,
                error::ObservationError,
                intended::{IntendedDeviceList, KeptDeviceList},
                observed_set::ObservedSet,
                transition::ObservedTransition,
            },
        },
    },
};
use pigeon_platform::error_chain::chain_text;
use pigeon_store::{
    database::Transaction,
    error::StoreError,
    offered_keys::OfferedKeys,
    own_device_notices::{self, ChangeId as StoreChangeId},
};

#[cfg(test)]
pub(in crate::profile) use self::adopt::set_before_adoption_swap;
pub(crate) use self::baselines::{ActivationLists, write_activation_baseline};
use self::errors::own_record_error;
pub(in crate::profile) use self::errors::own_store_error;
pub(in crate::profile) use self::events::EventHub;
pub use self::events::{OwnDeviceEvent, OwnDeviceEvents};
use self::intended_check::check_intended_change;
pub use self::notices::{
    ChangeId, NoticeAnswer, NoticeAnswerState, NoticeId, OwnDeviceNotice, OwnDeviceNoticeKind,
    StoredNotice,
};
pub use self::queries::AnswerError;
#[cfg(test)]
use self::read_back_hook::before_read_back;
#[cfg(test)]
pub(crate) use self::read_back_hook::set_before_read_back;
use crate::profile::Profile;
use crate::{
    error::{RecordCause, SdkError},
    linking::OfferedListing,
    own_list::RevocationWitness,
};

mod adopt;
mod baselines;
mod errors;
mod events;
mod intended_check;
mod notices;
mod queries;
#[cfg(test)]
mod read_back_hook;
mod rotation_join;

/// A keep of bytes that no gated operation signed through the keep path (ADR
/// 0027 section 2.3): every change the list carries raises its notice, except
/// the baseline of an account creation.
pub(in crate::profile) enum ByteKeep<'a> {
    /// A list signed with no intended change: every change it carries raises
    /// its notice. The keeps of a recovery's listing rounds, which store a list
    /// before any baseline exists, take this form.
    Plain(&'a [u8]),
    /// The first list of a new account: its baseline observation, with the
    /// own key listed. [`Profile::keep_created_records_with`] makes it, and it asks
    /// for the witness only account creation holds.
    Creation(&'a [u8]),
    /// The first keep of a recovery from the seed: stored with the
    /// unconfirmed mark, and with no baseline yet (the baseline is written
    /// when the listing is confirmed).
    RecoveryFirst(&'a [u8]),
}

impl<'a> ByteKeep<'a> {
    /// The signed list this keep stores.
    pub(in crate::profile) const fn bytes(&self) -> &'a [u8] {
        match self {
            ByteKeep::Plain(bytes) | ByteKeep::Creation(bytes) | ByteKeep::RecoveryFirst(bytes) => {
                bytes
            }
        }
    }
}

/// A keep of a list that a gated operation signed (ADR 0027 section 2.3). An
/// exemption from the notices exists only inside the [`IntendedDeviceList`]
/// the signer of a gated operation returns; this module can neither build nor
/// widen one. A keep holds that list by value: the keep observes it once and
/// turns it into the [`KeptDeviceList`] that is published, the only form that
/// carries the bytes out of `pigeon-crypto`.
pub(in crate::profile) enum SignedKeep<'a> {
    /// Reconcile and the recovery rounds that finish or give up: the join
    /// signed again, with no change of its own except the tombstones of the
    /// offered keys that the failure rule of A9 revokes (ADR 0027 section 2.3).
    Joined(IntendedDeviceList),
    /// Linking step A9: the offered key is listed, which is the intended
    /// change of the operation, with the failure-rule tombstones of earlier
    /// offered keys. Only the witness step four makes carries the key (ADR
    /// 0027 section 2.3), and the list's signer recorded the same change.
    Offering(&'a OfferedListing, IntendedDeviceList),
    /// A revocation the user confirmed (spec section 3.2): the key of the
    /// witness, which only the spent authorization makes, is revoked, as the
    /// list's signer recorded, with the failure-rule tombstones (ADR 0027
    /// section 2.3, rows "Revoking a device" and "A standby device revoking its
    /// own key").
    Revoking(&'a RevocationWitness, IntendedDeviceList),
}

impl SignedKeep<'_> {
    /// The key this keep offers, if it is an A9 keep.
    pub(in crate::profile) const fn offered(&self) -> Option<&DeviceAuthPublicKey> {
        match self {
            SignedKeep::Offering(offered, _) => Some(offered.key().as_crypto()),
            SignedKeep::Joined(_) | SignedKeep::Revoking(..) => None,
        }
    }

    /// The list with the change its signer recorded.
    const fn intended(&self) -> &IntendedDeviceList {
        match self {
            SignedKeep::Joined(signed)
            | SignedKeep::Offering(_, signed)
            | SignedKeep::Revoking(_, signed) => signed,
        }
    }

    /// The list with the change its signer recorded, by value.
    fn into_intended(self) -> IntendedDeviceList {
        match self {
            SignedKeep::Joined(signed)
            | SignedKeep::Offering(_, signed)
            | SignedKeep::Revoking(_, signed) => signed,
        }
    }
}

/// What the keep observed: the change id of the notices it raised, for the
/// event after the commit, and the transition the own-records writer must show
/// (`None`: the profile has no baseline yet).
#[derive(Default)]
pub(in crate::profile) struct Kept {
    /// The notices the keep raised, if any.
    pub(in crate::profile) change: Option<StoreChangeId>,
    /// The observation of the kept list.
    pub(in crate::profile) transition: Option<ObservedTransition>,
}

impl Profile {
    /// Observes the raw bytes of an own `DeviceList` from any path of ADR 0027
    /// section 2.2, **before** the caller verifies or joins it. A list that
    /// does not decode, belongs to another account or has a bad signature
    /// teaches nothing and is no error here; with no anchor nothing is
    /// observed. Errors: `OwnRecordInvalid`, `Store`.
    pub(crate) fn observe_received_own_list(
        &self,
        account_id: &AccountId,
        keys: &AccountKeys,
        bytes: &[u8],
    ) -> Result<(), SdkError> {
        self.observe_attempts(|transaction| {
            Ok(self
                .observe_received_own_list_in(transaction, account_id, keys, bytes)?
                .change)
        })
    }

    /// As [`Profile::observe_received_own_list`], inside `transaction`, for a
    /// writer that observes a received list in the transaction of its own
    /// write. Returns the change id of the notices raised (reported after the
    /// commit) and the transition (`None`: nothing observed).
    pub(in crate::profile) fn observe_received_own_list_in(
        &self,
        transaction: &Transaction<'_>,
        account_id: &AccountId,
        keys: &AccountKeys,
        bytes: &[u8],
    ) -> Result<Kept, SdkError> {
        let own_key = self.signer.public_key()?;
        let (observed, anchor) = own_device_notices::load_observation_in(transaction, account_id)
            .map_err(own_store_error)?;
        let Some(anchor) = anchor else {
            return Ok(Kept::default());
        };
        check_anchor_key(&anchor, &own_key)?;
        let transition = match ObservedTransition::observe_received(bytes, keys, &observed, &anchor)
        {
            Ok(transition) => transition,
            Err(ObservationError::Record(_) | ObservationError::WrongAccount) => {
                return Ok(Kept::default());
            }
            Err(other) => return Err(own_record_error(other)),
        };
        let change = self.commit_transition_in(transaction, &transition)?;
        Ok(Kept {
            change,
            transition: Some(transition),
        })
    }

    /// Observes `served`, a list of a learning exit, inside `transaction`, with
    /// no second check of what its verification checked. [`VerifiedOwnList`]
    /// verifies with no held list, so the list is whole: the step sees every key
    /// of it, also at the cap of the observed set. Returns as
    /// [`Profile::observe_received_own_list_in`].
    fn observe_served_list_in(
        &self,
        transaction: &Transaction<'_>,
        account_id: &AccountId,
        served: &VerifiedOwnList,
    ) -> Result<Kept, SdkError> {
        let own_key = self.signer.public_key()?;
        let (observed, anchor) = own_device_notices::load_observation_in(transaction, account_id)
            .map_err(own_store_error)?;
        let Some(anchor) = anchor else {
            return Ok(Kept::default());
        };
        check_anchor_key(&anchor, &own_key)?;
        let transition = ObservedTransition::observe_verified(served.list(), &observed, &anchor)
            .map_err(own_record_error)?;
        let change = self.commit_transition_in(transaction, &transition)?;
        Ok(Kept {
            change,
            transition: Some(transition),
        })
    }

    /// Joins the observed set with the list a gated operation signed, inside
    /// the keep's transaction (ADR 0027 section 2.3); returns the notices'
    /// change id and the kept form of the signed list, the only form that is
    /// published. With no anchor the list is kept with no exemption. A keep for
    /// a device whose own key is revoked in the observed set is refused (2.4),
    /// except the keep that revokes it.
    pub(in crate::profile) fn observe_kept(
        &self,
        transaction: &Transaction<'_>,
        account_id: &AccountId,
        keep: SignedKeep<'_>,
        offered_before: Option<&OfferedKeys>,
    ) -> Result<(Kept, KeptDeviceList), SdkError> {
        let own_key = self.signer.public_key()?;
        let (observed, anchor) = own_device_notices::load_observation_in(transaction, account_id)
            .map_err(own_store_error)?;
        let Some(anchor) = anchor else {
            return Ok((Kept::default(), keep.into_intended().without_exemption()));
        };
        refuse_removed_device(&anchor, &observed, &own_key)?;
        check_intended_change(&keep, offered_before, &own_key)?;
        let (transition, kept) =
            ObservedTransition::observe_kept(keep.into_intended(), &observed, &anchor)
                .map_err(own_record_error)?;
        let change = self.commit_transition_in(transaction, &transition)?;
        Ok((
            Kept {
                change,
                transition: Some(transition),
            },
            kept,
        ))
    }

    /// Joins the observed set with the list of a keep of bytes, inside the
    /// keep's transaction, as a list that raises its notices (ADR 0027 section
    /// 2.3). `list` is `keep`'s bytes, verified. With no anchor only account
    /// creation observes. A keep for a device whose own key is revoked in the
    /// observed set is refused (2.4).
    pub(in crate::profile) fn observe_bytes_kept(
        &self,
        transaction: &Transaction<'_>,
        account_id: &AccountId,
        list: &VerifiedDeviceList,
        keep: ByteKeep<'_>,
    ) -> Result<Kept, SdkError> {
        let own_key = self.signer.public_key()?;
        let (observed, anchor) = own_device_notices::load_observation_in(transaction, account_id)
            .map_err(own_store_error)?;
        let transition = match (&anchor, keep) {
            (None, ByteKeep::Creation(_)) => {
                ObservedTransition::account_creation(list, &own_key).map_err(own_record_error)?
            }
            (None, ByteKeep::Plain(_) | ByteKeep::RecoveryFirst(_)) => {
                return Ok(Kept::default());
            }
            (
                Some(anchor),
                ByteKeep::Plain(_) | ByteKeep::Creation(_) | ByteKeep::RecoveryFirst(_),
            ) => {
                refuse_removed_device(anchor, &observed, &own_key)?;
                ObservedTransition::observe_verified(list, &observed, anchor)
                    .map_err(own_record_error)?
            }
        };
        let change = self.commit_transition_in(transaction, &transition)?;
        Ok(Kept {
            change,
            transition: Some(transition),
        })
    }

    /// Wakes the owned handle and, when a stream was taken, queues the event of
    /// the notices a commit raised. Called after the commit, never inside it (ADR 0027 section
    /// 2.5). The wake comes first and does not depend on the read-back: the
    /// notices are stored, so a front end that is told to list them finds them
    /// even when the read for the event fails: the notice stays in the store and
    /// is reported when a stream is taken.
    pub(in crate::profile) fn report(&self, change: Option<StoreChangeId>) {
        let Some(change_id) = change else {
            return;
        };
        self.events.wake();
        if !self.events.is_taken() {
            return;
        }
        match self.read_back(change_id) {
            Ok(notices) => {
                self.events.emit(OwnDeviceEvent::OwnDeviceListNotice {
                    change_id: ChangeId::from_store(change_id),
                    notices,
                });
            }
            Err(error) => {
                tracing::warn!(error = %chain_text(&error), "raised notices could not be read back for the event");
            }
        }
    }

    /// The notices of `change_id` as the store holds them now, in ascending notice id
    /// order.
    fn read_back(&self, change_id: StoreChangeId) -> Result<Vec<StoredNotice>, StoreError> {
        if let Some(fault) = before_read_back() {
            return Err(fault);
        }
        Ok(own_device_notices::notices(&self.database)?
            .iter()
            .filter(|notice| notice.change_id() == change_id)
            .map(StoredNotice::from_store)
            .collect())
    }
}

/// The one rule of a keep for a removed device (ADR 0027 section 2.4): the
/// anchor must name `own_key`, and a keep is refused with
/// [`SdkError::OwnDeviceRemoved`] while `observed` holds `own_key` as revoked.
fn refuse_removed_device(
    anchor: &OwnDeviceAnchor,
    observed: &ObservedSet,
    own_key: &DeviceAuthPublicKey,
) -> Result<(), SdkError> {
    check_anchor_key(anchor, own_key)?;
    if observed.is_revoked(own_key) {
        return Err(SdkError::OwnDeviceRemoved);
    }
    Ok(())
}

/// The anchor stores the own key of its profile: one that names another key is
/// local corruption.
fn check_anchor_key(
    anchor: &OwnDeviceAnchor,
    device_key: &DeviceAuthPublicKey,
) -> Result<(), SdkError> {
    if anchor.own_key() == device_key {
        Ok(())
    } else {
        Err(SdkError::OwnRecordInvalid(RecordCause(
            RecordError::InvalidKey,
        )))
    }
}

/// Nothing runs before the read-back of a report in a product build.
#[cfg(not(test))]
const fn before_read_back() -> Option<StoreError> {
    None
}

#[cfg(test)]
pub(crate) mod tests;
