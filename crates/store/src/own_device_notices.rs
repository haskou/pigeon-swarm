// SPDX-License-Identifier: AGPL-3.0-only
//! The own-device notice records (ADR 0027 sections 2.1, 2.4 and 6): the observed set of the
//! profile's own account and the notices raised when a verified own `DeviceList` showed a change
//! this device did not make.
//!
//! Every writer of the observed set and of new notices takes an [`ObservedTransition`], which
//! only the observation step of `pigeon-crypto` makes (ADR 0027 section 2.2); no function here
//! takes a bare list or set. [`commit_in`] writes it as a compare-and-swap on
//! [`ObservedTransition::previous`] in the caller's [`Transaction`], so the set, its notices and
//! the held-list update are stored together or not at all. [`answer`] is the one other write: it
//! moves the notices of one change out of `pending` and adds none. Only a commit that drops keys
//! under a floor deletes notices, the answered ones of a dropped key, and folds its pending ones
//! into the one pending aggregate (ADR 0027 section 2.10 point 2). Records (all public data):
//! `own.observed_set.v1`, `own.observation_anchor.v1` and `own.device_list_notices.v1` (format
//! `0x02`, at most 3 199 notices). Every field is decoded strictly; a record that fails is local
//! corruption, never skipped and never written over. Layouts: ADR 0027 section 10.1.

use pigeon_crypto::account::AccountId;
use pigeon_crypto::identity_records::device_list::observation::anchor::OwnDeviceAnchor;
use pigeon_crypto::identity_records::device_list::observation::notice::{
    NoticeAnswer, NoticeAnswerState, OwnDeviceNotice, OwnDeviceNoticeKind,
};
use pigeon_crypto::identity_records::device_list::observation::observed_set::ObservedSet;
use pigeon_crypto::identity_records::device_list::observation::raw::RawObservation;
use pigeon_crypto::identity_records::device_list::observation::transition::ObservedTransition;

use std::collections::BTreeSet;

use zeroize::Zeroizing;

use crate::database::{Database, RawRecords, Transaction};
use crate::error::{OwnDeviceError, StoreError};

mod codec;
mod stored;

use self::codec::{MAX_NOTICES, Notices, RawNotice, RawNotices};
pub use self::stored::{ChangeId, NoticeId, StoredNotice};

/// The name of the observed set record.
const OBSERVED_SET_RECORD: &str = "own.observed_set.v1";
/// The name of the notices record.
const NOTICES_RECORD: &str = "own.device_list_notices.v1";
/// The name of the anchor record.
const ANCHOR_RECORD: &str = "own.observation_anchor.v1";

/// The observed set of an account and the anchor stored with it.
pub type Observation = (ObservedSet, Option<OwnDeviceAnchor>);

/// The observed set of the profile's own account `account_id`, with the
/// version the `ObservationFull` record stores, and its anchor (own key,
/// listing id L, baseline tombstone set T), the input of every observation
/// step after the baseline: the empty set and no anchor while nothing was
/// observed yet. One read of the two records, each strictly decoded, the
/// anchor against the set; each key of the set is checked for canonical form
/// once and the anchor takes its keys from the set.
///
/// # Errors
///
/// [`OwnDeviceError::ObservedSetMalformed`] for a set or an anchor that is not
/// canonical, an anchor that does not match the set, or one of the two
/// without the other; [`OwnDeviceError::OwnDeviceNoticesMalformed`],
/// [`StoreError::BackendFault`].
pub fn load_observation(
    database: &Database,
    account_id: &AccountId,
) -> Result<Observation, StoreError> {
    observation_on(database, account_id)
}

/// As [`load_observation`], inside a [`Transaction`] (it sees the
/// transaction's own writes).
///
/// # Errors
///
/// As [`load_observation`].
pub fn load_observation_in(
    transaction: &Transaction<'_>,
    account_id: &AccountId,
) -> Result<Observation, StoreError> {
    observation_on(transaction, account_id)
}

/// The two records of [`load_observation`] with every rule of their layout
/// checked and no key, for a read that only denies: the send permit and the
/// sweep of the own rows. `None` while nothing was observed yet.
///
/// # Errors
///
/// As [`load_observation`], but a key that is not canonical is no error.
pub fn load_raw_observation(
    database: &Database,
    account_id: &AccountId,
) -> Result<Option<RawObservation>, StoreError> {
    raw_observation_on(database, account_id)
}

/// As [`load_raw_observation`], inside a [`Transaction`].
///
/// # Errors
///
/// As [`load_raw_observation`].
pub fn load_raw_observation_in(
    transaction: &Transaction<'_>,
    account_id: &AccountId,
) -> Result<Option<RawObservation>, StoreError> {
    raw_observation_on(transaction, account_id)
}

/// Every notice, answered ones included, in ascending notice id order. Every
/// key is checked for canonical form, each distinct key once.
///
/// # Errors
///
/// [`OwnDeviceError::OwnDeviceNoticesMalformed`] for a record whose layout or
/// whose key is not canonical, [`StoreError::BackendFault`].
pub fn notices(database: &Database) -> Result<Vec<StoredNotice>, StoreError> {
    Ok(notices_on(database)?.stored)
}

/// The notices still pending, in ascending notice id order: what the SDK
/// reports when its stream is taken and lists on request (ADR 0027 section
/// 2.4). The layout of the whole record is checked, and the key of a pending
/// notice only, each distinct key once: a read that returns no key checks none.
///
/// # Errors
///
/// As [`notices`].
pub fn pending_notices(database: &Database) -> Result<Vec<StoredNotice>, StoreError> {
    let record = database.get(NOTICES_RECORD)?;
    let Some(record) = record else {
        return Ok(Vec::new());
    };
    Ok(RawNotices::parse(&record)?
        .checked(RawNotice::is_pending)?
        .stored)
}

/// Refuses a notices record whose layout is not canonical, and checks no key:
/// what the open of a profile reads of the notices (ADR 0028 section 2.10).
/// Nothing stored is a record that is fine.
///
/// # Errors
///
/// [`OwnDeviceError::OwnDeviceNoticesMalformed`], [`StoreError::BackendFault`].
pub fn check_notices_layout(database: &Database) -> Result<(), StoreError> {
    full_version_on(database).map(drop)
}

/// Commits one observation step inside `transaction`: if the stored observed
/// set (with its `ObservationFull` version) is still exactly
/// [`ObservedTransition::previous`] and the stored anchor is
/// [`ObservedTransition::anchor`], writes the new set and appends its notices
/// under one new change id, which it returns (`None` when the step raised no
/// notice), after it deleted the answered notices of the keys the step dropped
/// ([`ObservedTransition::dropped`]) and folded their pending ones, those it
/// raises included, into the aggregate under that change id; it writes
/// [`ObservedTransition::next_anchor`] when the step changed the anchor. A
/// baseline transition (its previous set is empty) commits only while nothing
/// is stored, and writes its anchor with the first set. A transition that
/// changes nothing writes nothing but is still checked against the stored set
/// and anchor.
///
/// # Errors
///
/// [`OwnDeviceError::ObservedSetChanged`] when the stored set is no longer the
/// transition's starting point, or the stored anchor is not the one the
/// transition was judged against (observe again from a fresh read, which
/// reports a stored set that is not canonical as
/// [`OwnDeviceError::ObservedSetMalformed`]; the caller returns the error from its
/// closure so the transaction rolls back);
/// [`OwnDeviceError::OwnDeviceNoticesFull`] past the bound of ADR 0027 section
/// 2.4, which the observation step cannot reach (a stored record that does
/// not keep it is corruption);
/// [`OwnDeviceError::OwnDeviceNoticesMalformed`], [`StoreError::BackendFault`].
pub fn commit_in(
    transaction: &Transaction<'_>,
    transition: &ObservedTransition,
    raised_at_unix_seconds: u64,
) -> Result<Option<ChangeId>, StoreError> {
    let stored_notices = transaction.get(NOTICES_RECORD)?;
    // The layout first: a step that changes nothing checks no key of a notice.
    let raw_notices = stored_notices
        .as_deref()
        .map(|record| RawNotices::parse(record))
        .transpose()?;
    let full_version = raw_notices
        .as_ref()
        .and_then(RawNotices::observation_full_version);
    let previous = transition.previous();
    let is_baseline = previous.is_empty();
    let expected_set = (!is_baseline).then(|| previous.to_bytes());
    let anchor = transition.anchor().to_bytes();
    let expected_anchor = (!is_baseline).then_some(anchor.as_slice());
    let stored_set = transaction.get(OBSERVED_SET_RECORD)?;
    let stored_anchor = transaction.get(ANCHOR_RECORD)?;
    if stored_set.as_deref().map(Vec::as_slice) != expected_set.as_deref()
        || stored_anchor.as_deref().map(Vec::as_slice) != expected_anchor
        || full_version != previous.observation_full_version()
    {
        return Err(StoreError::OwnDevice(OwnDeviceError::ObservedSetChanged));
    }
    if transition.changes_nothing() {
        return Ok(None);
    }
    let mut notices = raw_notices
        .map(|raw| raw.checked(|_| true))
        .transpose()?
        .unwrap_or_default();
    let next_anchor = transition.next_anchor().to_bytes();
    if is_baseline || next_anchor != anchor {
        write(
            transaction,
            ANCHOR_RECORD,
            expected_anchor,
            &next_anchor,
            StoreError::OwnDevice(OwnDeviceError::ObservedSetChanged),
        )?;
    }
    write(
        transaction,
        OBSERVED_SET_RECORD,
        expected_set.as_deref(),
        &transition.observed().to_bytes(),
        StoreError::OwnDevice(OwnDeviceError::ObservedSetChanged),
    )?;
    let deleted = delete_answered_of_dropped(&mut notices, transition);
    let raises = !transition.notices().is_empty() || holds_pending_of_dropped(&notices, transition);
    if !raises && !deleted {
        return Ok(None);
    }
    let change_id = if raises {
        let change_id = ChangeId(notices.next_change_id);
        notices.next_change_id = next(notices.next_change_id)?;
        let at = Stamp {
            change_id,
            list_version: transition.list_version(),
            raised_at_unix_seconds,
        };
        append(&mut notices, transition, at)?;
        fold_pending_of_dropped(&mut notices, transition, at)?;
        if notices.stored.len() > MAX_NOTICES {
            return Err(StoreError::OwnDevice(OwnDeviceError::OwnDeviceNoticesFull));
        }
        Some(change_id)
    } else {
        None
    };
    write(
        transaction,
        NOTICES_RECORD,
        stored_notices.as_deref().map(Vec::as_slice),
        &notices.encode(),
        StoreError::OwnDevice(OwnDeviceError::ObservedSetChanged),
    )?;
    Ok(change_id)
}

/// Deletes the answered notices that name a key `transition` dropped from the
/// observed set (ADR 0027 section 2.10 point 2); the pending ones are folded
/// by [`fold_pending_of_dropped`]. Whether any was deleted.
fn delete_answered_of_dropped(notices: &mut Notices, transition: &ObservedTransition) -> bool {
    let dropped = transition.dropped();
    let before = notices.stored.len();
    notices.stored.retain(|stored| {
        stored.answer == NoticeAnswerState::Pending
            || !stored
                .notice
                .key()
                .is_some_and(|(_, key)| dropped.contains(&key))
    });
    notices.stored.len() != before
}

/// Whether a stored notice is pending and names a key `transition` dropped
/// from the observed set: the commit then folds it, so it raises a change.
fn holds_pending_of_dropped(notices: &Notices, transition: &ObservedTransition) -> bool {
    notices
        .stored
        .iter()
        .any(|stored| is_pending_of_dropped(stored, transition))
}

/// Whether `stored` is a pending notice that names a key `transition`
/// dropped.
fn is_pending_of_dropped(stored: &StoredNotice, transition: &ObservedTransition) -> bool {
    stored.answer == NoticeAnswerState::Pending
        && stored
            .notice
            .key()
            .is_some_and(|(_, key)| transition.dropped().contains(&key))
}

/// Folds the pending notices that name a key `transition` dropped, those this
/// commit raised included, into the one aggregate `DeviceAddedAndRemoved`:
/// their records leave and its count grows by one per such key (ADR 0027
/// section 2.10 point 2), so every keyed notice names a key the observed set
/// holds. Called after the answered ones were deleted.
fn fold_pending_of_dropped(
    notices: &mut Notices,
    transition: &ObservedTransition,
    at: Stamp,
) -> Result<(), StoreError> {
    let mut folded_keys = BTreeSet::new();
    notices.stored.retain(|stored| {
        if !is_pending_of_dropped(stored, transition) {
            return true;
        }
        if let Some((_, key)) = stored.notice.key() {
            folded_keys.insert(key.serialize());
        }
        false
    });
    // At most the 1 024 keys of one observed set.
    let count = u32::try_from(folded_keys.len()).unwrap_or(u32::MAX);
    if count == 0 {
        return Ok(());
    }
    add_to_aggregate(notices, count, at)
}

/// The change, list version and time of the notices one commit writes.
#[derive(Clone, Copy)]
struct Stamp {
    change_id: ChangeId,
    list_version: u64,
    raised_at_unix_seconds: u64,
}

impl Stamp {
    /// A pending notice of this commit.
    const fn pending(self, notice_id: NoticeId, notice: OwnDeviceNotice) -> StoredNotice {
        StoredNotice {
            notice_id,
            change_id: self.change_id,
            notice,
            list_version: self.list_version,
            raised_at_unix_seconds: self.raised_at_unix_seconds,
            answer: NoticeAnswerState::Pending,
        }
    }
}

/// Adds `count` removed keys to the one aggregate `DeviceAddedAndRemoved`
/// record under `at`: to its count while it is pending, in place of it once
/// it was answered, or as a new record when there is none (ADR 0027 section
/// 2.10 point 4), so at most one aggregate exists. The count saturates: it is
/// shown, never decided on, so it never refuses an observation.
fn add_to_aggregate(notices: &mut Notices, count: u32, at: Stamp) -> Result<(), StoreError> {
    let new_notice_id = NoticeId(notices.next_notice_id);
    let (notice_id, total) = match notices.aggregate_mut() {
        Some(aggregate) => {
            let total = match aggregate.answer {
                NoticeAnswerState::Pending => aggregate
                    .notice
                    .removed_count()
                    .map_or(count, |held| held.saturating_add(count)),
                NoticeAnswerState::Mine | NoticeAnswerState::NotMine => count,
            };
            (aggregate.notice_id, total)
        }
        None => (new_notice_id, count),
    };
    let stored = at.pending(
        notice_id,
        OwnDeviceNotice::aggregate(total)
            .map_err(|_| StoreError::OwnDevice(OwnDeviceError::OwnDeviceNoticesFull))?,
    );
    if let Some(aggregate) = notices.aggregate_mut() {
        *aggregate = stored;
    } else {
        notices.next_notice_id = next(notices.next_notice_id)?;
        notices.stored.push(stored);
    }
    Ok(())
}

/// Answers every notice of `change_id` with `answer`: the only way out of
/// `pending` (ADR 0027 section 2.4). Local only: it signs, revokes and sends
/// nothing.
///
/// # Errors
///
/// [`OwnDeviceError::NoticeChangeUnknown`] when no notice has that change id;
/// [`OwnDeviceError::NoticeChangeAnswered`] when the change is already answered
/// (nothing changes); [`OwnDeviceError::OwnDeviceNoticesChanged`] when the record
/// changed between the read and the write; [`OwnDeviceError::OwnDeviceNoticesMalformed`],
/// [`StoreError::BackendFault`].
pub fn answer(
    database: &Database,
    change_id: ChangeId,
    answer: NoticeAnswer,
) -> Result<(), StoreError> {
    database.transaction(|transaction| {
        let stored = transaction
            .get(NOTICES_RECORD)?
            .ok_or(StoreError::OwnDevice(OwnDeviceError::NoticeChangeUnknown))?;
        let mut notices = Notices::decode(&stored)?;
        let mut of_change = notices
            .stored
            .iter_mut()
            .filter(|notice| notice.change_id == change_id)
            .peekable();
        if of_change.peek().is_none() {
            return Err(StoreError::OwnDevice(OwnDeviceError::NoticeChangeUnknown));
        }
        for notice in of_change {
            if notice.answer != NoticeAnswerState::Pending {
                return Err(StoreError::OwnDevice(OwnDeviceError::NoticeChangeAnswered));
            }
            notice.answer = answer.state();
        }
        write(
            transaction,
            NOTICES_RECORD,
            Some(stored.as_slice()),
            &notices.encode(),
            StoreError::OwnDevice(OwnDeviceError::OwnDeviceNoticesChanged),
        )
    })
}

/// Whether the stored observed set and anchor are exactly those `transition`
/// produced: the proof, inside the writer of the own records, that the list
/// it stores was observed in this transaction.
pub(crate) fn shows_observed(
    reader: &impl RawRecords,
    transition: &ObservedTransition,
) -> Result<bool, StoreError> {
    let set = reader.get(OBSERVED_SET_RECORD)?;
    let anchor = reader.get(ANCHOR_RECORD)?;
    Ok(
        set.as_deref().map(Vec::as_slice) == Some(transition.observed().to_bytes().as_slice())
            && anchor.as_deref().map(Vec::as_slice)
                == Some(transition.next_anchor().to_bytes().as_slice()),
    )
}

/// Whether no anchor is stored (the profile has no baseline yet).
pub(crate) fn has_no_anchor(reader: &impl RawRecords) -> Result<bool, StoreError> {
    Ok(reader.get(ANCHOR_RECORD)?.is_none())
}

/// Appends the notices of `transition` under `at`; the `ObservationFull`
/// notice resets the one record instead of adding one, and the aggregate
/// `DeviceAddedAndRemoved` goes to the one record ([`add_to_aggregate`]). The
/// caller checks the bound once the pending notices of dropped keys are
/// folded.
fn append(
    notices: &mut Notices,
    transition: &ObservedTransition,
    at: Stamp,
) -> Result<(), StoreError> {
    for notice in transition.notices() {
        if let Some(removed_count) = notice.removed_count() {
            add_to_aggregate(notices, removed_count, at)?;
            continue;
        }
        let stored = at.pending(NoticeId(notices.next_notice_id), *notice);
        let full_record = notices.stored.iter_mut().find(|held| {
            notice.kind() == OwnDeviceNoticeKind::ObservationFull && held.notice == *notice
        });
        if let Some(full_record) = full_record {
            *full_record = StoredNotice {
                notice_id: full_record.notice_id,
                ..stored
            };
        } else {
            notices.next_notice_id = next(notices.next_notice_id)?;
            notices.stored.push(stored);
        }
    }
    Ok(())
}

/// The id after `id`.
fn next(id: u64) -> Result<u64, StoreError> {
    id.checked_add(1)
        .ok_or(StoreError::OwnDevice(OwnDeviceError::OwnDeviceNoticesFull))
}

/// A compare-and-swap write of `value` under `name`: inserted when
/// `expected` is `None`, replaced only if the stored value is still
/// `expected`; `lost` when it is not.
fn write(
    writer: &impl RawRecords,
    name: &str,
    expected: Option<&[u8]>,
    value: &[u8],
    lost: StoreError,
) -> Result<(), StoreError> {
    let written = match expected {
        None => writer.put_if_absent(name, value)?,
        Some(expected) => writer.replace_if(name, expected, value)?,
    };
    if written { Ok(()) } else { Err(lost) }
}

/// The version the `ObservationFull` record stores, from the layout of the
/// record alone: no key is checked.
fn full_version_on(reader: &impl RawRecords) -> Result<Option<u64>, StoreError> {
    reader
        .get(NOTICES_RECORD)?
        .map(|record| RawNotices::parse(&record).map(|raw| raw.observation_full_version()))
        .transpose()
        .map(Option::flatten)
}

fn notices_on(reader: &impl RawRecords) -> Result<Notices, StoreError> {
    reader
        .get(NOTICES_RECORD)?
        .map(|record| Notices::decode(&record))
        .transpose()
        .map(Option::unwrap_or_default)
}

/// The two records of the observation, read once, with the version the
/// `ObservationFull` record stores: `None` while nothing was observed.
struct StoredObservation {
    set: Zeroizing<Vec<u8>>,
    anchor: Zeroizing<Vec<u8>>,
    full_version: Option<u64>,
}

/// The stored observation: both records, or neither with no `ObservationFull`
/// notice.
fn stored_observation(reader: &impl RawRecords) -> Result<Option<StoredObservation>, StoreError> {
    let full_version = full_version_on(reader)?;
    match (
        reader.get(OBSERVED_SET_RECORD)?,
        reader.get(ANCHOR_RECORD)?,
        full_version,
    ) {
        (Some(set), Some(anchor), full_version) => Ok(Some(StoredObservation {
            set,
            anchor,
            full_version,
        })),
        (None, None, None) => Ok(None),
        (Some(_), None, _) | (None, Some(_), _) | (None, None, Some(_)) => Err(malformed_set()),
    }
}

const fn malformed_set() -> StoreError {
    StoreError::OwnDevice(OwnDeviceError::ObservedSetMalformed)
}

fn observation_on(
    reader: &impl RawRecords,
    account_id: &AccountId,
) -> Result<Observation, StoreError> {
    let Some(stored) = stored_observation(reader)? else {
        return Ok((ObservedSet::empty(*account_id), None));
    };
    let observed = ObservedSet::from_bytes(&stored.set, account_id, stored.full_version)
        .map_err(|_| malformed_set())?;
    let anchor =
        OwnDeviceAnchor::from_bytes(&stored.anchor, &observed).map_err(|_| malformed_set())?;
    Ok((observed, Some(anchor)))
}

fn raw_observation_on(
    reader: &impl RawRecords,
    account_id: &AccountId,
) -> Result<Option<RawObservation>, StoreError> {
    stored_observation(reader)?
        .map(|stored| {
            RawObservation::from_rows(&stored.set, &stored.anchor, account_id, stored.full_version)
        })
        .transpose()
        .map_err(|_| malformed_set())
}

#[cfg(test)]
mod codec_tests;
