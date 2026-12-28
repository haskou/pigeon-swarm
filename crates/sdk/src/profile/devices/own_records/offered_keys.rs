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
        offered::{self, NextBase, OfferedRefusal},
    },
};
use pigeon_crypto::{
    account::AccountId,
    device_auth::DeviceAuthPublicKey,
    error::RecordError,
    identity_records::device_list::{
        DeviceSet,
        observation::{
            intended::{IntendedDeviceList, KeptDeviceList},
            observed_set::ObservedSet,
        },
    },
};
use pigeon_store::{
    database::Transaction,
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
        devices::{
            own_observation::{ByteKeep, Kept, SignedKeep},
            own_revoked_rows,
        },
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
/// signer takes the join ([`ListBase::join`]); the base with the offered keys
/// revoked is only for decisions.
pub(crate) struct ListBase {
    /// The join of the kept list and the lists given: the set the signer
    /// signs over, and the highest version among them as its floor.
    join: VerifiedJoin,
    /// The devices the next list holds (`join` with every offered key revoked)
    /// and the offered keys whose tombstones they carry: the one change of the
    /// next list that its signer records as intended besides the operation's
    /// own (ADR 0027 section 2.3), never a change of a joined list.
    next: NextBase,
    /// The list this device kept, if any: whether a node serves it is part of
    /// what [`ListBase::settles`] decides.
    kept: Option<VerifiedOwnList>,
    /// Where a key that a list dropped below its floor still has its
    /// `added_at`.
    added_at: AddedAt,
}

/// The sources of the `added_at` of a key that no list at hand names any more.
///
/// A list that revokes a key below its floor holds no entry for it, so once
/// this device kept such a list (the first round of a call that goes on, or a
/// call before a restart) no list that is kept or served names the key. The
/// `added_at` is then read from every list the base was built from, which
/// include the lists earlier rounds saw, and from the observed set, which holds
/// the key of this device after its floor dropped the others (ADR 0027 section
/// 2.10). The smallest value found is the one the join would hold (ADR 0011
/// point 7.3).
///
/// An unconfirmed recovery has no observed set (its keeps observe nothing
/// before the baseline), and a restart forgets the lists of the call. For the
/// key of this device one more bound stands in: this device keeps no list
/// without its own key but one that revokes it, so a kept list with a floor `F`
/// that names no entry of the key dropped it below `F`, and the key was first
/// listed at `F - 1` at the latest. A list revokes the key by that bound only
/// when its floor is `F` or above.
struct AddedAt {
    lists: Vec<DeviceSet>,
    observed: ObservedSet,
    /// The key of this device and the latest version that can have listed it,
    /// when the kept list holds a floor and no entry of the key.
    own_dropped: Option<(DeviceAuthPublicKey, u64)>,
}

impl AddedAt {
    fn of(&self, key: &DeviceAuthPublicKey) -> Option<u64> {
        let bound = self
            .own_dropped
            .filter(|(own, _)| own == key)
            .map(|(_, bound)| bound);
        self.lists
            .iter()
            .filter_map(|devices| devices.added_at(key))
            .chain(self.observed.added_at(key))
            .chain(bound)
            .min()
    }
}

impl ListBase {
    /// The join the signer signs over.
    pub(crate) const fn join(&self) -> &VerifiedJoin {
        &self.join
    }

    /// The devices the next list holds: the join with every offered key
    /// revoked.
    pub(crate) const fn devices(&self) -> &DeviceSet {
        self.next.devices()
    }

    /// The highest version known to exist: the new list is one above it.
    pub(crate) const fn version_floor(&self) -> u64 {
        self.join.version_floor()
    }

    /// The offered keys the signer tombstones: those the join still holds.
    pub(crate) fn offered_tombstones(&self) -> &[DeviceAuthPublicKey] {
        self.next.tombstones()
    }

    /// Whether `devices` revoke `key`, by a tombstone or by a floor, with the
    /// `added_at` of the lists this base was built from and of the observed
    /// set: the one rule is [`offered::revoked_by`].
    pub(crate) fn revoked_in(&self, devices: &DeviceSet, key: &DeviceAuthPublicKey) -> bool {
        offered::revoked_by(devices, key, |key| self.added_at.of(key))
    }

    /// Whether the join holds no entry for `key` and the floor of the join
    /// revokes it: a key that a list this device kept dropped below its floor.
    /// Nothing is left to revoke, and a plan that revokes it again would find
    /// no key in the join.
    pub(crate) fn dropped_below_its_floor(&self, key: &DeviceAuthPublicKey) -> bool {
        self.join.devices().added_at(key).is_none() && self.revoked_in(self.join.devices(), key)
    }

    /// Whether `served` leaves nothing to sign (ADR 0025 section 9.9, "The A9
    /// failure rule"): the one rule is [`offered::nothing_left_to_sign`].
    pub(crate) fn settles(&self, served: &VerifiedOwnList) -> bool {
        offered::nothing_left_to_sign(&self.next, self.kept.as_ref(), served)
    }
}

impl ByteKeep<'_> {
    /// What this keep does with the unconfirmed mark. A signed keep always
    /// carries it.
    const fn mark(&self) -> Mark {
        match self {
            ByteKeep::RecoveryFirst(_) => Mark::SetWithFirstKeep,
            ByteKeep::Plain(_) | ByteKeep::Creation(_) => Mark::Carry,
        }
    }
}

/// What a keep reads before it writes: the records and offered keys the
/// profile holds, and the records verified again (the pin of the identity
/// document's post-quantum key).
struct Held {
    records: Option<OwnRecords>,
    pin: Option<PublishedRecords>,
    offered: Option<OfferedKeys>,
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
        let kept = self.published_records_crypto(account_id)?;
        let known: Vec<&VerifiedOwnList> = kept
            .iter()
            .map(PublishedRecords::core_list)
            .chain(lists.iter().copied())
            .collect();
        let join = VerifiedJoin::of(account_id, &known).map_err(|error| match error {
            CoreError::Record(record) => SdkError::PeerRecord(RecordCause(record)),
            other => SdkError::Core(CoreCause(other)),
        })?;
        let own_key = self.signer().public_key()?;
        let own_dropped = kept.as_ref().and_then(|records| {
            let devices = records.core_list().devices();
            let bound = devices.floor().checked_sub(1).filter(|bound| *bound > 0)?;
            devices
                .added_at(&own_key)
                .is_none()
                .then_some((own_key, bound))
        });
        let added_at = AddedAt {
            lists: known.iter().map(|list| list.devices().clone()).collect(),
            observed: self.observed_device_set(account_id)?,
            own_dropped,
        };
        let offered: Vec<DeviceAuthPublicKey> = self.offered_keys()?.keys().copied().collect();
        let next = offered::next_base(&join, &offered, listing, |key| added_at.of(key))
            .map_err(|error| SdkError::OwnRecordInvalid(RecordCause(error)))?;
        Ok(ListBase {
            join,
            next,
            kept: kept.as_ref().map(|records| records.core_list().clone()),
            added_at,
        })
    }

    /// As [`Profile::keep_published_records`], and records `offered` as a key
    /// whose linking is not settled in the same transaction, before the first
    /// request. The witness is made only by step four, with its intended change
    /// (ADR 0027 section 2.3); a bare key or bare bytes are not accepted.
    /// Nothing is written on error. Returns the kept list, the only form that
    /// is published.
    pub(crate) fn keep_offered_records(
        &self,
        account_id: &AccountId,
        identity_doc: &[u8],
        device_list: IntendedDeviceList,
        offered: &OfferedListing,
    ) -> Result<KeptDeviceList, SdkError> {
        self.keep_signed_records(
            account_id,
            identity_doc,
            SignedKeep::Offering(offered, device_list),
        )
    }

    /// As [`Profile::keep_published_records`], for the join that reconcile or a
    /// recovery round signs again (`OwnListChange::Rejoin`): `device_list`
    /// carries only the tombstones of the offered keys as its signer recorded
    /// them, the one change that raises no notice (ADR 0027 section 2.3); every
    /// other change raises its notice. Returns the kept list.
    pub(crate) fn keep_joined_records(
        &self,
        account_id: &AccountId,
        identity_doc: &[u8],
        device_list: IntendedDeviceList,
    ) -> Result<KeptDeviceList, SdkError> {
        self.keep_signed_records(account_id, identity_doc, SignedKeep::Joined(device_list))
    }

    /// As [`Profile::keep_published_records`], for the list a user-confirmed
    /// revocation signs (spec section 3.2): `witness` comes only from the spent
    /// authorization; `device_list` carries the revocation and the failure-rule
    /// tombstones, the changes that raise no notice (ADR 0027 section 2.3).
    /// Returns the kept list.
    pub(crate) fn keep_revoking_records(
        &self,
        account_id: &AccountId,
        identity_doc: &[u8],
        device_list: IntendedDeviceList,
        witness: &RevocationWitness,
    ) -> Result<KeptDeviceList, SdkError> {
        self.keep_signed_records(
            account_id,
            identity_doc,
            SignedKeep::Revoking(witness, device_list),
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

    /// Keeps the two records, the second a list of bytes, in one
    /// compare-and-swap with the offered keys. A keep of bytes carries no
    /// exemption: its list raises its notices.
    pub(in crate::profile) fn keep_byte_records(
        &self,
        account_id: &AccountId,
        identity_doc: &[u8],
        keep: ByteKeep<'_>,
    ) -> Result<(), SdkError> {
        self.keep_byte_records_with(account_id, identity_doc, keep, |_| Ok(()))
    }

    /// As [`Self::keep_byte_records`], with `also` run inside the same
    /// transaction after the records are stored: what must be kept with them or
    /// not at all. When `also` fails nothing of the keep is written.
    pub(in crate::profile) fn keep_byte_records_with(
        &self,
        account_id: &AccountId,
        identity_doc: &[u8],
        keep: ByteKeep<'_>,
        also: impl FnOnce(&Transaction<'_>) -> Result<(), SdkError>,
    ) -> Result<(), SdkError> {
        let held = self.load_held(account_id)?;
        let new = Self::verify_kept(account_id, identity_doc, keep.bytes(), &held)?;
        let mark = keep.mark();
        // The observed set is joined with the kept list in the same
        // transaction (ADR 0027 section 2.3), so a crash cannot leave the list
        // kept and its changes unobserved, or the other way round. The event
        // is queued after the commit.
        let change = self.transact(|transaction| {
            let kept =
                self.observe_bytes_kept(transaction, account_id, new.device_list_crypto(), keep)?;
            self.store_kept(transaction, &held, &new, &kept, mark, None)?;
            also(transaction)?;
            Ok(kept.change)
        })?;
        self.report(change);
        Ok(())
    }

    /// As [`Self::keep_byte_records`], for a list a gated operation signed:
    /// the signed list is observed first, with the exemption its signer
    /// recorded, and the bytes that are verified and stored are those of the
    /// kept list it becomes. A held document that is newer than `identity_doc`
    /// stays: the caller read it before its requests. Returns that kept list,
    /// the only form that is published.
    pub(in crate::profile) fn keep_signed_records(
        &self,
        account_id: &AccountId,
        identity_doc: &[u8],
        keep: SignedKeep<'_>,
    ) -> Result<KeptDeviceList, SdkError> {
        let held = self.load_held(account_id)?;
        let offered = keep.offered().copied();
        let (change, list) = self.transact(|transaction| {
            let (kept, list) =
                self.observe_kept(transaction, account_id, keep, held.offered.as_ref())?;
            let new = Self::verify_kept(account_id, identity_doc, list.bytes(), &held)?
                .with_no_older_doc(held.pin.as_ref());
            self.store_kept(
                transaction,
                &held,
                &new,
                &kept,
                Mark::Carry,
                offered.as_ref(),
            )?;
            Ok((kept.change, list))
        })?;
        self.report(change);
        Ok(list)
    }

    /// The records and the offered keys the profile holds for `account_id`,
    /// read before a keep writes. The stored records are verified again, so
    /// their post-quantum identity key can be pinned.
    fn load_held(&self, account_id: &AccountId) -> Result<Held, SdkError> {
        pigeon_store::account_binding::check_bound(&self.database, account_id)?;
        let records = own_records::load(&self.database)?;
        let pin = records
            .as_ref()
            .map(|record| PublishedRecords::from_record(account_id, record))
            .transpose()?;
        let offered = offered_keys::load(&self.database)?;
        Ok(Held {
            records,
            pin,
            offered,
        })
    }

    /// Verifies the records of a keep: the identity document and the list
    /// `device_list`, under the post-quantum key the held records pin.
    fn verify_kept(
        account_id: &AccountId,
        identity_doc: &[u8],
        device_list: &[u8],
        held: &Held,
    ) -> Result<PublishedRecords, SdkError> {
        PublishedRecords::verify(
            account_id,
            identity_doc,
            device_list,
            held.pin
                .as_ref()
                .map(|pin| pin.identity_doc_crypto().keys().identity_pq_public_key()),
        )
    }

    /// Writes a keep inside its transaction: the verified records `new`, with
    /// the unconfirmed mark `mark` does, the observed transition of `kept`, and
    /// the offered keys (`offered` added, every key the list revokes dropped).
    /// A list that leaves an earlier offered key unrevoked is refused (only
    /// `offered` may remain).
    fn store_kept(
        &self,
        transaction: &Transaction<'_>,
        held: &Held,
        new: &PublishedRecords,
        kept: &Kept,
        mark: Mark,
        offered: Option<&DeviceAuthPublicKey>,
    ) -> Result<(), SdkError> {
        let after = settled(
            held.offered.as_ref(),
            offered,
            new.device_list.devices_crypto(),
            held.pin
                .as_ref()
                .map(|pin| pin.device_list.devices_crypto()),
        )?;
        let changes_the_set = match &held.offered {
            Some(before) => *before != after,
            None => !after.is_empty(),
        };
        let record = match mark {
            Mark::Carry => {
                let unconfirmed = held
                    .records
                    .as_ref()
                    .is_some_and(OwnRecords::listing_unconfirmed);
                if unconfirmed {
                    new.to_record()?.with_unconfirmed_listing()
                } else {
                    new.to_record()?
                }
            }
            Mark::SetWithFirstKeep if held.records.is_none() => {
                new.to_record()?.with_unconfirmed_listing()
            }
            Mark::SetWithFirstKeep => {
                return Err(StoreError::OwnRecord(OwnRecordError::OwnRecordsChanged).into());
            }
        };
        if kept.transition.is_none() {
            own_revoked_rows::delete_keep_revocations(
                transaction,
                held.pin.as_ref(),
                new,
                &self.queue_drop(),
            )?;
        }
        let observed = kept
            .transition
            .as_ref()
            .map_or(Observed::NoBaseline, Observed::List);
        own_records::replace_in(transaction, held.records.as_ref(), &record, observed)?;
        if changes_the_set {
            offered_keys::replace_in(transaction, held.offered.as_ref(), &after)?;
        }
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
    held: Option<&DeviceSet>,
) -> Result<OfferedKeys, SdkError> {
    let earlier: Vec<DeviceAuthPublicKey> = before
        .into_iter()
        .flat_map(OfferedKeys::keys)
        .copied()
        .collect();
    let change = offered::keep(&earlier, offered, devices, |key| {
        held.and_then(|held| held.added_at(key))
    })
    .map_err(|refusal| match refusal {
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
