// SPDX-License-Identifier: AGPL-3.0-only
//! The own-device notice in the SDK (ADR 0027 sections 2.2 to 2.6 and 2.8): the
//! one place where an own `DeviceList` that reaches this device is observed,
//! and where its notices are stored, reported and answered.
//!
//! Two writers of the observed set, and only two. A received list goes through
//! `ObservedTransition::observe_received` before it is verified or joined,
//! since a verify-then-join would drop keys at the cap of 1 024; no received
//! path may call `observe_verified`. The keep (`Profile::keep_records`) joins
//! the list a gated operation signed, before its first request leaves; only
//! there is a change exempt from notices, and only the intended change its
//! signer recorded (ADR 0027 section 2.3). Both commit the transition, its
//! notices and the rotation mark in one transaction and report the event after
//! the commit. The anchor is written by one of three operations (section 2.6);
//! with none, nothing is observed. Undecodable records and a keep for a removed
//! device are refused.
#![deny(clippy::wildcard_enum_match_arm)] // state table (spec 3.2.1): list every variant, no `_`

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
                transition::ObservedTransition,
            },
        },
    },
};
use pigeon_platform::error_chain::chain_text;
use pigeon_store::{
    database::Transaction,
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
mod rotation_join;

/// What a keep stores and what it means for the observation (ADR 0027 section
/// 2.3): the signed list and which operation signed it. An exemption from the
/// notices exists only inside the [`IntendedDeviceList`] the signer of a gated
/// operation returns; this module can neither build nor widen one. A keep
/// holds that list by value: the keep observes it once and turns it into the
/// [`KeptDeviceList`] that is published.
pub(in crate::profile) enum Keep<'a> {
    /// A list signed with no intended change: every change it carries raises
    /// its notice. The keeps of a recovery's listing rounds, which store a list
    /// before any baseline exists, take this form.
    Plain(&'a [u8]),
    /// Reconcile and the recovery rounds that finish or give up: the join
    /// signed again, with no change of its own except the tombstones of the
    /// offered keys that the failure rule of A9 revokes (ADR 0027 section 2.3).
    Joined(IntendedDeviceList),
    /// The first list of a new account: its baseline observation, with the
    /// own key listed. [`Profile::keep_created_records`] makes it, and it asks
    /// for the witness only account creation holds.
    Creation(&'a [u8]),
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
            Keep::Offering(offered, _) => Some(offered.key().as_crypto()),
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

    /// The list with the change its signer recorded, by value, for a gated
    /// keep.
    fn into_intended(self) -> Option<IntendedDeviceList> {
        match self {
            Keep::Joined(signed) | Keep::Offering(_, signed) | Keep::Revoking(_, signed) => {
                Some(signed)
            }
            Keep::Plain(_) | Keep::Creation(_) | Keep::RecoveryFirst(_) => None,
        }
    }
}

/// What the keep observed: the change id of the notices it raised, for the
/// event after the commit, the transition the own-records writer must show
/// (`None`: the profile has no baseline yet), and the kept form of a signed
/// list the keep carried.
#[derive(Default)]
pub(in crate::profile) struct Kept {
    /// The notices the keep raised, if any.
    pub(in crate::profile) change: Option<StoreChangeId>,
    /// The observation of the kept list.
    pub(in crate::profile) transition: Option<ObservedTransition>,
    /// The signed list of a gated keep, kept: the form that is published.
    pub(in crate::profile) list: Option<KeptDeviceList>,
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
        self.observe_attempts(account_id, keys, bytes, None)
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
        let observed = own_device_notices::load_observed_set_in(transaction, account_id)
            .map_err(own_store_error)?;
        let Some(anchor) = own_device_notices::load_own_anchor_in(transaction, account_id)
            .map_err(own_store_error)?
        else {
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
            list: None,
        })
    }

    /// Joins the observed set with the list a gated operation keeps, inside the
    /// keep's transaction (ADR 0027 section 2.3); returns the notices' change
    /// id and the kept form of a signed list. With no anchor only account
    /// creation observes, and a signed list is kept with no exemption. A keep
    /// for a device whose own key is revoked in the observed set is refused
    /// (2.4), except the keep that revokes it.
    pub(in crate::profile) fn observe_kept(
        &self,
        transaction: &Transaction<'_>,
        account_id: &AccountId,
        list: &VerifiedDeviceList,
        keep: Keep<'_>,
        offered_before: Option<&OfferedKeys>,
    ) -> Result<Kept, SdkError> {
        let own_key = self.signer.public_key()?;
        let observed = own_device_notices::load_observed_set_in(transaction, account_id)
            .map_err(own_store_error)?;
        let anchor = own_device_notices::load_own_anchor_in(transaction, account_id)
            .map_err(own_store_error)?;
        let (transition, kept) = match (&anchor, keep) {
            (None, Keep::Creation(_)) => {
                let creation = ObservedTransition::account_creation(list, &own_key);
                (creation.map_err(own_record_error)?, None)
            }
            (None, keep) => {
                let list = keep
                    .into_intended()
                    .map(IntendedDeviceList::without_exemption);
                return Ok(Kept {
                    list,
                    ..Kept::default()
                });
            }
            (Some(anchor), keep) => {
                check_anchor_key(anchor, &own_key)?;
                if observed.is_revoked(&own_key) {
                    return Err(SdkError::OwnDeviceRemoved);
                }
                if let Some(signed) = keep.intended() {
                    check_intended_change(&keep, offered_before, &own_key, signed)?;
                }
                match keep.into_intended() {
                    Some(signed) => {
                        let kept = ObservedTransition::observe_kept(signed, &observed, anchor);
                        let (transition, kept) = kept.map_err(own_record_error)?;
                        (transition, Some(kept))
                    }
                    None => (
                        ObservedTransition::observe_verified(list, &observed, anchor)
                            .map_err(own_record_error)?,
                        None,
                    ),
                }
            }
        };
        let change = self.commit_transition_in(transaction, &transition)?;
        Ok(Kept {
            change,
            transition: Some(transition),
            list: kept,
        })
    }

    /// Queues the event of the notices a commit raised. Called after the
    /// commit, never inside it (ADR 0027 section 2.5). A notice that cannot be
    /// read back stays in the store and is reported at the next unlock.
    pub(in crate::profile) fn report(&self, change: Option<StoreChangeId>) {
        let Some(change_id) = change else {
            return;
        };
        match own_device_notices::notices(&self.database) {
            Ok(all) => {
                let notices: Vec<StoredNotice> = all
                    .iter()
                    .filter(|notice| notice.change_id() == change_id)
                    .map(StoredNotice::from_store)
                    .collect();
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

#[cfg(test)]
pub(crate) mod tests;
