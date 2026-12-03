// SPDX-License-Identifier: AGPL-3.0-only
//! The keys a `DeviceList` of this device offered, and the rule for the next
//! own list after a publication that may have reached a node (ADR 0025 section
//! 2.8.4, A9; ADR 0014 section 2.9).
//!
//! A9 keeps the signed list that lists the offered key K before the first
//! request leaves. If the publication ends without K settled, any node may
//! serve those bytes and every holder lists K as active: a join never drops an
//! addition (ADR 0011 section 2.6, merge point 3), only a tombstone does. So
//! the next list this device signs is built from
//! [`Profile::next_list_base`]: its version is above `max(kept, held, fetched)`
//! and its devices are the join of those lists with every offered key revoked.
//! The kept list is never discarded (a fork) nor published again unchanged. One
//! fact decides, never an error variant: the record of K is written in the keep
//! transaction before the first request ([`Profile::keep_offered_records`]) and
//! goes only when the linking is settled or a kept list revokes the key.

use pigeon_core::{
    error::CoreError,
    own_list::{
        VerifiedJoin, VerifiedOwnList,
        offered::{self, OfferedRefusal},
    },
};
use pigeon_crypto::{
    account::AccountId,
    device_auth::DeviceAuthPublicKey,
    error::RecordError,
    identity_records::device_list::{DeviceSet, observation::intended::IntendedDeviceList},
};
use pigeon_store::{
    error::{OwnRecordError, StoreError},
    offered_keys::{self, OfferedKeys},
    own_records::{self, Observed, OwnRecords},
};

use super::PublishedRecords;
use crate::{
    error::{CoreCause, RecordCause, SdkError},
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

/// What the next own `DeviceList` is built from (module documentation); public
/// data. [`Profile::next_list_base`] is the only maker and always joins the
/// list this device kept, so no caller can build a base that leaves it out. The
/// signer takes the join ([`ListBase::join`]); the offered-keys-revoked devices
/// are only for decisions.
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
    /// each read back through the canonical check of a device key. Errors:
    /// `OfferedKeysMalformed` is local corruption; nothing is rewritten over it
    /// and no list is signed from it.
    pub(crate) fn offered_keys(&self) -> Result<OfferedKeys, SdkError> {
        Ok(offered_keys::load(&self.database)?.unwrap_or_default())
    }

    /// The base of the next own `DeviceList` (module documentation): the kept
    /// list joined to `lists` (the verified lists fetched for `account_id`),
    /// every offered key revoked, at the highest version. `listing` is the key
    /// an earlier round kept, which the failure rule does not revoke (ADR 0025
    /// A9 point 2).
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
            .map(PublishedRecords::core_list)
            .chain(lists.iter().copied())
            .collect();
        let join = VerifiedJoin::of(account_id, &known).map_err(|error| match error {
            CoreError::Record(record) => SdkError::PeerRecord(RecordCause(record)),
            other => SdkError::Core(CoreCause(other)),
        })?;
        let offered: Vec<DeviceAuthPublicKey> = self.offered_keys()?.keys().copied().collect();
        let base = offered::next_base(&join, &offered, listing)
            .map_err(|error| SdkError::OwnRecordInvalid(RecordCause(error)))?;
        Ok(ListBase {
            join,
            devices: base.devices().clone(),
            offered_revoked: base.revoked().to_vec(),
        })
    }

    /// As [`Profile::keep_published_records`], and records `offered` as a key
    /// whose linking is not settled in the same transaction, before the first
    /// request. The witness is made only by step four, with its intended change
    /// (ADR 0027 section 2.3); a bare key or bare bytes are not accepted.
    /// Nothing is written on error.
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

    /// As [`Profile::keep_published_records`], for the join that reconcile or a
    /// recovery round signs again (`OwnListChange::Rejoin`): `device_list`
    /// carries only the tombstones of the offered keys as its signer recorded
    /// them, the one change that raises no notice (ADR 0027 section 2.3); every
    /// other change raises its notice.
    pub(crate) fn keep_joined_records(
        &self,
        account_id: &AccountId,
        identity_doc: &[u8],
        device_list: &IntendedDeviceList,
    ) -> Result<(), SdkError> {
        self.keep_records(account_id, identity_doc, &Keep::Joined(device_list))
    }

    /// As [`Profile::keep_published_records`], for the list a user-confirmed
    /// revocation signs (spec section 3.2): `witness` comes only from the spent
    /// authorization; `device_list` carries the revocation and the failure-rule
    /// tombstones, the changes that raise no notice (ADR 0027 section 2.3).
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
    /// be stored (A9, `GrantsNotStored`). Errors: `OfferedKeysMalformed`,
    /// `OfferedKeysChanged`, `Sqlite`.
    pub(crate) fn forget_offered_key(&self, key: &DeviceAuthPublicKey) -> Result<(), SdkError> {
        let Some(before) = offered_keys::load(&self.database)? else {
            return Ok(());
        };
        offered_keys::replace(&self.database, Some(&before), &before.without(key))?;
        Ok(())
    }

    /// Keeps the two records in one compare-and-swap with the offered keys:
    /// `offered` is added when given, every key the kept list revokes is
    /// removed. A list that leaves an earlier offered key unrevoked is refused
    /// (only `offered` may remain).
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
        let after = settled(before.as_ref(), offered, new.device_list.devices())?;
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
                new.device_list.as_core().list(),
                keep,
                before.as_ref(),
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

/// The record of offered keys after a kept list: the verdict of
/// [`offered::keep`] applied to `before`, with `offered` added (its cap is the
/// store's) and every key the list revokes dropped. The refusals of the rule
/// are mapped to [`SdkError::OwnRecordInvalid`].
fn settled(
    before: Option<&OfferedKeys>,
    offered: Option<&DeviceAuthPublicKey>,
    devices: &DeviceSet,
) -> Result<OfferedKeys, SdkError> {
    let earlier: Vec<DeviceAuthPublicKey> = before
        .into_iter()
        .flat_map(OfferedKeys::keys)
        .copied()
        .collect();
    let change = offered::keep(&earlier, offered, devices).map_err(|refusal| match refusal {
        OfferedRefusal::UnrevokedEarlierKey => {
            SdkError::OwnRecordInvalid(RecordCause(RecordError::InvalidJoinState))
        }
        OfferedRefusal::OfferedKeyUnlisted => {
            SdkError::OwnRecordInvalid(RecordCause(RecordError::UnknownDevice))
        }
    })?;
    let record = before.cloned().unwrap_or_default();
    let with = match change.add() {
        Some(key) => record.with(*key)?,
        None => record,
    };
    Ok(with.without_settled(|key| change.settled().contains(key)))
}
