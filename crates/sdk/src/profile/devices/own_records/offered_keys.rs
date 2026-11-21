// SPDX-License-Identifier: AGPL-3.0-only
//! The keys a `DeviceList` of this device offered, and the rule for the next
//! own list after a publication that may have reached a node (ADR 0025 section
//! 2.8.4, A9 "A9 when the publication fails" and "The record of K"; ADR 0014
//! section 2.9; card PS-710).
//!
//! **The rule.** A9 keeps the signed list that lists the offered key K before
//! the first request leaves. If the publication then ends without K listed
//! and settled, any node may hold and serve those bytes, and every holder lists
//! K as active from then on: a join never drops an addition (ADR 0011 section
//! 2.6, merge list, point 3), only a tombstone does. So the next `DeviceList` this device
//! signs, whatever it is for, is built from [`Profile::next_list_base`]:
//!
//! 1. its version is above `max(kept, held, fetched)`, the version of the list
//!    this device kept, of the lists it holds and of the verified list it
//!    fetched just before; and
//! 2. its devices are the join of those lists with every offered key revoked.
//!
//! It never discards the kept list (another list at the kept version is a fork)
//! and never publishes the kept bytes again unchanged (they list K).
//!
//! **One fact decides, never the error variant.** The scope of the rule is
//! "at least one publish request left the device". The record of K is written
//! in the same transaction that keeps the list, before the first request is
//! handed to the transport ([`Profile::keep_offered_records`]), so the record
//! *is* that fact, and it survives a kill of the application at any point of
//! the publication. No error of the publication adds to it or removes from it:
//! it is removed only when the linking is settled (the grants are stored,
//! [`Profile::store_linked_device_grants`]), or when a kept list revokes the
//! key.

use pigeon_core::{
    error::CoreError,
    own_list::{VerifiedJoin, VerifiedOwnList},
};
use pigeon_crypto::{
    account::AccountId,
    device_auth::DeviceAuthPublicKey,
    error::RecordError,
    identity_records::device_list::{
        DeviceSet, DeviceStatus, observation::intended::IntendedDeviceList,
    },
};
use pigeon_store::{
    error::{OwnRecordError, StoreError},
    offered_keys::{self, OfferedKeys},
    own_records::{self, Observed, OwnRecords},
};

use super::PublishedRecords;
use crate::{
    error::SdkError,
    linking::OfferedListing,
    own_list::RevocationWitness,
    profile::{
        Profile,
        devices::{own_observation::Keep, own_revoked_rows},
    },
};

/// What a keep does with the unconfirmed mark of the records (ADR 0025 2.8.4,
/// the recovery paragraph; `own_records::listing`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::profile) enum Mark {
    /// The new records carry the mark the held ones have (none when nothing is
    /// held): a keep never clears it and never sets it.
    Carry,
    /// The first keep of a recovery: the records are stored with the mark, and
    /// nothing may be held yet.
    SetWithFirstKeep,
}

/// What the next own `DeviceList` is built from (the rule in the module
/// documentation). Public data.
///
/// The fields are private and [`Profile::next_list_base`] is the only maker,
/// and it always joins the list this device kept: no caller passes a floor,
/// and no caller can build a base that leaves the kept list out (card PS-816,
/// H4). The join is what the signer takes ([`ListBase::join`]); the effective
/// devices, with the offered keys revoked, are only for decisions.
pub(crate) struct ListBase {
    /// The join of the kept list and the lists given: the set the signer
    /// signs over, and the highest version among them as its floor.
    join: VerifiedJoin,
    /// `join` with every offered key revoked: the devices the next list
    /// holds, for the decisions that compare it with a served list.
    devices: DeviceSet,
    /// The offered keys whose tombstones `devices` carries (the failure rule
    /// of A9): the one change of the next list that its signer records as
    /// intended besides the operation's own (ADR 0027 section 2.3), never a
    /// change of a joined list.
    offered_revoked: Vec<DeviceAuthPublicKey>,
}

impl ListBase {
    /// The join the signer signs over.
    pub(crate) const fn join(&self) -> &VerifiedJoin {
        &self.join
    }

    /// The devices the next list holds: the join with every offered key
    /// revoked.
    pub(crate) const fn devices(&self) -> &DeviceSet {
        &self.devices
    }

    /// The highest version known to exist: the new list is one above it.
    pub(crate) const fn version_floor(&self) -> u64 {
        self.join.version_floor()
    }

    /// The offered keys the next list revokes.
    pub(crate) fn offered_revoked(&self) -> &[DeviceAuthPublicKey] {
        &self.offered_revoked
    }
}

impl Keep<'_> {
    /// What this keep does with the unconfirmed mark.
    const fn mark(&self) -> Mark {
        match self {
            Keep::RecoveryFirst(_) => Mark::SetWithFirstKeep,
            Keep::Plain(_)
            | Keep::Joined(_)
            | Keep::Creation(_)
            | Keep::Offering(..)
            | Keep::Revoking(..) => Mark::Carry,
        }
    }
}

impl Profile {
    /// The keys offered in lists this device kept whose linking is not settled,
    /// each read back through the canonical check of a device key.
    ///
    /// # Errors
    /// [`SdkError::Store`] with `OfferedKeysMalformed` for a stored record that
    /// is not exactly what the store writes: local corruption, nothing is
    /// rewritten over it and no list is signed from it.
    pub(crate) fn offered_keys(&self) -> Result<OfferedKeys, SdkError> {
        Ok(offered_keys::load(&self.database)?.unwrap_or_default())
    }

    /// The base of the next own `DeviceList` (module documentation): the kept
    /// list joined to `lists`, every offered key revoked, and the highest
    /// version among them.
    ///
    /// `lists` are the verified lists the caller holds and fetched for
    /// `account_id`; the profile adds the list it kept. `listing` is the key
    /// that an earlier round **of the publication in progress** listed and
    /// kept (`None` in its first round): that kept list recorded it as
    /// offered, and the failure rule does not revoke it while the publication
    /// lists it again. A key a new linking offers is never passed here before
    /// its own list is kept, so a key that an earlier, failed linking offered
    /// is revoked (ADR 0025 A9 point 2). Nothing is signed or written.
    ///
    /// # Errors
    /// The errors of [`Profile::published_records`]; [`SdkError::PeerRecord`]
    /// with `DeviceListFull` when the join holds more keys than a list names;
    /// [`SdkError::Store`] with `OfferedKeysMalformed` for a damaged record of
    /// offered keys; [`SdkError::OwnRecordInvalid`] with `UnknownDevice` when an
    /// offered key is in no list (local corruption: the record is written with
    /// the list that names the key).
    #[expect(
        clippy::wildcard_enum_match_arm,
        reason = "`CoreError` is an error enum, not a state: the named variants map and every other one is passed on as it is"
    )]
    pub(crate) fn next_list_base(
        &self,
        account_id: &AccountId,
        lists: &[&VerifiedOwnList],
        listing: Option<&DeviceAuthPublicKey>,
    ) -> Result<ListBase, SdkError> {
        let kept = self.published_records(account_id)?;
        let known: Vec<&VerifiedOwnList> = kept
            .iter()
            .map(PublishedRecords::kept_list)
            .chain(lists.iter().copied())
            .collect();
        let join = VerifiedJoin::of(account_id, &known).map_err(|error| match error {
            CoreError::Record(record) => SdkError::PeerRecord(record),
            other => SdkError::Core(other),
        })?;
        let offered_revoked: Vec<DeviceAuthPublicKey> = self
            .offered_keys()?
            .keys()
            .copied()
            .filter(|key| Some(key) != listing)
            .collect();
        let mut devices = join.devices().clone();
        for key in &offered_revoked {
            devices.revoke(key).map_err(SdkError::OwnRecordInvalid)?;
        }
        Ok(ListBase {
            join,
            devices,
            offered_revoked,
        })
    }

    /// As [`Profile::keep_published_records`], and records the key of
    /// `offered` as a key whose linking is not settled, in the same
    /// transaction and so before the first request that carries the list
    /// leaves. `offered` is the witness only step four makes (ADR 0027 section
    /// 2.3 and card C2), and `device_list` is the list step four signed with
    /// its intended change (the listing of that key and the failure-rule
    /// tombstones, card PS-829): those are the only changes of the keep that
    /// raise no notice, so neither a bare key nor bare bytes are accepted.
    ///
    /// # Errors
    /// As [`Profile::keep_published_records`]; [`SdkError::OwnRecordInvalid`]
    /// with `UnknownDevice` when `device_list` does not list `offered`, or its
    /// signer recorded another listing or the revocation of a key that was not
    /// offered; [`SdkError::Store`] with `OfferedKeysFull` or
    /// `OfferedKeysMalformed`. Nothing is written on any error.
    pub(crate) fn keep_offered_records(
        &self,
        account_id: &AccountId,
        identity_doc: &[u8],
        device_list: &IntendedDeviceList,
        offered: &OfferedListing,
    ) -> Result<(), SdkError> {
        self.keep_records(
            account_id,
            identity_doc,
            &Keep::Offering(offered, device_list),
        )
    }

    /// As [`Profile::keep_published_records`], for the join that reconcile or
    /// a recovery round signs again (`pigeon_core::own_list::OwnListChange::Rejoin`):
    /// `device_list` carries, as its signer recorded it, the one change of the
    /// keep that raises no notice, the tombstones of the offered keys (ADR
    /// 0027 section 2.3, the failure rule). Every other change of the join
    /// raises its notice.
    ///
    /// # Errors
    /// As [`Profile::keep_published_records`]; [`SdkError::OwnRecordInvalid`]
    /// with `UnknownDevice` when the signer recorded a listing, or the
    /// revocation of a key that was not offered.
    pub(crate) fn keep_joined_records(
        &self,
        account_id: &AccountId,
        identity_doc: &[u8],
        device_list: &IntendedDeviceList,
    ) -> Result<(), SdkError> {
        self.keep_records(account_id, identity_doc, &Keep::Joined(device_list))
    }

    /// As [`Profile::keep_published_records`], for the list a revocation the
    /// user confirmed signs (spec section 3.2): `witness` is the one only the
    /// spent authorization of that operation makes, and `device_list` carries,
    /// as its signer recorded it, the revocation of the key `witness` stands
    /// for (the key of another device, or this device's own key) and the
    /// failure-rule tombstones of the offered keys: those are the only changes
    /// of the keep that raise no notice (ADR 0027 section 2.3). The keys the
    /// list newly revokes start the rotation of the write keys in the same
    /// transaction (section 2.8, trigger b), except this device's own.
    ///
    /// # Errors
    /// As [`Profile::keep_published_records`]; [`SdkError::OwnRecordInvalid`]
    /// with `UnknownDevice` when the signer did not record the revocation of
    /// the key of `witness`, recorded a listing, or recorded the revocation of
    /// a key that was neither that key nor offered; [`SdkError::OwnDeviceRemoved`]
    /// when this device was removed already. Nothing is written on any error.
    pub(crate) fn keep_revoking_records(
        &self,
        account_id: &AccountId,
        identity_doc: &[u8],
        device_list: &IntendedDeviceList,
        witness: &RevocationWitness,
    ) -> Result<(), SdkError> {
        self.keep_records(
            account_id,
            identity_doc,
            &Keep::Revoking(witness, device_list),
        )
    }

    /// Removes `key` from the offered keys on its own: the linking is settled
    /// because the device is listed and linked, although its grants could not
    /// be stored (A9, `GrantsNotStored`).
    ///
    /// # Errors
    /// [`SdkError::Store`]: `OfferedKeysMalformed`, `OfferedKeysChanged`,
    /// `Sqlite`.
    pub(crate) fn forget_offered_key(&self, key: &DeviceAuthPublicKey) -> Result<(), SdkError> {
        let Some(before) = offered_keys::load(&self.database)? else {
            return Ok(());
        };
        offered_keys::replace(&self.database, Some(&before), &before.without(key))?;
        Ok(())
    }

    /// Keeps the two records in one compare-and-swap with the set of offered
    /// keys: `offered` is added when given, and every key that the kept list
    /// revokes is removed. `mark` says what happens to the unconfirmed mark.
    ///
    /// A new list that leaves an earlier offered key unrevoked is refused
    /// (the rule of the module documentation is checked here as well as built
    /// by [`Profile::next_list_base`], so a signer that skips the base cannot
    /// drop it silently): the one key being offered now is the only
    /// exception.
    pub(in crate::profile) fn keep_records(
        &self,
        account_id: &AccountId,
        identity_doc: &[u8],
        keep: &Keep<'_>,
    ) -> Result<(), SdkError> {
        let device_list = keep.bytes();
        let offered = keep.offered();
        crate::profile::stored_seed::check_bound(&self.database, account_id)?;
        let held = own_records::load(&self.database)?;
        let pin = held
            .as_ref()
            .map(|record| PublishedRecords::from_record(account_id, record))
            .transpose()?;
        let new = PublishedRecords::verify(
            account_id,
            identity_doc,
            device_list,
            pin.as_ref()
                .map(|held| held.identity_doc.keys().identity_pq_public_key()),
        )?;
        let before = offered_keys::load(&self.database)?;
        refuse_unrevoked_earlier_keys(before.as_ref(), offered, new.device_list.devices())?;
        let after = settled(
            before.clone().unwrap_or_default(),
            offered,
            new.device_list.devices(),
        )?;
        let changes_the_set = match &before {
            Some(before) => *before != after,
            None => !after.is_empty(),
        };
        let record = match keep.mark() {
            Mark::Carry => {
                let unconfirmed = held.as_ref().is_some_and(OwnRecords::listing_unconfirmed);
                if unconfirmed {
                    new.to_record()?.with_unconfirmed_listing()
                } else {
                    new.to_record()?
                }
            }
            Mark::SetWithFirstKeep if held.is_none() => new.to_record()?.with_unconfirmed_listing(),
            Mark::SetWithFirstKeep => {
                return Err(StoreError::OwnRecord(OwnRecordError::OwnRecordsChanged).into());
            }
        };
        // The observed set is joined with the kept list in the same
        // transaction (ADR 0027 section 2.3), so a crash cannot leave the list
        // kept and its changes unobserved, or the other way round. The event
        // is queued after the commit.
        let change = self.transact(|transaction| {
            let kept = self.observe_kept(
                transaction,
                account_id,
                new.device_list.list(),
                (keep, before.as_ref()),
            )?;
            if kept.transition.is_none() {
                own_revoked_rows::delete_keep_revocations(transaction, pin.as_ref(), &new)?;
            }
            let observed = kept
                .transition
                .as_ref()
                .map_or(Observed::NoBaseline, Observed::List);
            own_records::replace_in(transaction, held.as_ref(), &record, observed)?;
            if changes_the_set {
                offered_keys::replace_in(transaction, before.as_ref(), &after)?;
            }
            Ok(kept.change)
        })?;
        self.report(change);
        Ok(())
    }
}

/// Refuses a list that leaves a key of `before` unrevoked, other than the key
/// `offered` now (ADR 0025 A9: a join never drops an addition, only a
/// tombstone does, so the next list must carry the tombstone of every earlier
/// offered key).
fn refuse_unrevoked_earlier_keys(
    before: Option<&OfferedKeys>,
    offered: Option<&DeviceAuthPublicKey>,
    devices: &DeviceSet,
) -> Result<(), SdkError> {
    let unrevoked = |key: &&DeviceAuthPublicKey| {
        let is_offered_now = offered.is_some_and(|now| now == *key);
        !is_offered_now && !matches!(devices.status(key), Some(DeviceStatus::Revoked(_)))
    };
    if before.is_some_and(|keys| keys.keys().any(|key| unrevoked(&key))) {
        return Err(SdkError::OwnRecordInvalid(RecordError::InvalidJoinState));
    }
    Ok(())
}

/// `before` with `offered` added, and without every key that `devices` revokes
/// (a kept list that revokes a key settles it).
fn settled(
    before: OfferedKeys,
    offered: Option<&DeviceAuthPublicKey>,
    devices: &DeviceSet,
) -> Result<OfferedKeys, SdkError> {
    let with = match offered {
        Some(key) => {
            if devices.status(key).is_none() {
                return Err(SdkError::OwnRecordInvalid(RecordError::UnknownDevice));
            }
            before.with(*key)?
        }
        None => before,
    };
    Ok(with.without_settled(|key| matches!(devices.status(key), Some(DeviceStatus::Revoked(_)))))
}
