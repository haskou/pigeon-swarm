// SPDX-License-Identifier: AGPL-3.0-only
//! The own-device notice records (ADR 0027 sections 2.1, 2.4 and 6): the
//! observed set of the profile's own account and the notices raised when a
//! verified own `DeviceList` showed a change this device did not make.
//!
//! **Every writer of the observed set and of new notices takes an
//! [`ObservedTransition`]**, which only the observation step of `pigeon-crypto`
//! makes (ADR 0027 section 2.2): there is no function here that takes a bare
//! list or a bare set. [`commit_in`] writes a transition as a compare-and-swap
//! on [`ObservedTransition::previous`], in the caller's [`Transaction`], so the
//! set, its notices and the held-list update the same list causes are stored
//! together or not at all. [`answer`] is the one other write: it moves the
//! notices of one change out of `pending`, and can neither add a notice nor
//! touch the observed set (the only way out of `pending`, section 2.4).
//! No notice is ever deleted.
//!
//! Three records, all public data (keys and ids every verified list shows):
//!
//! - `own.observed_set.v1`: the canonical bytes of
//!   [`ObservedSet::to_bytes`] (`pigeon-crypto`, at most 1 024 keys, the
//!   displacement marks and the own key's id set included). Absent while
//!   nothing was observed; never stored empty.
//! - `own.observation_anchor.v1`: the canonical bytes of
//!   [`OwnDeviceAnchor::to_bytes`] (`pigeon-crypto`: the own key, its listing
//!   id L and the baseline tombstone set T, ADR 0027 section 2.6). Written
//!   once, in the transaction that writes the first observed set (a baseline
//!   transition), and never changed; present exactly when the observed set
//!   is.
//! - `own.device_list_notices.v1`, all integers big endian:
//!
//! ```text
//! format (1)            = 0x01
//! next_notice_id (8)
//! next_change_id (8)
//! count (4)             1..=3 198 (3 × 1 024 + 125 + 1, the bound of ADR 0027 section 2.4)
//! count × notice, in strictly ascending notice id order:
//!   notice_id (8)       1..next_notice_id
//!   change_id (8)       1..next_change_id; shared by every notice of one commit
//!   kind (1)            OwnDeviceNoticeKind byte, 0x01..=0x06
//!   list_version (8)    the version of the list that carried it
//!   raised_at (8)       local time, Unix seconds: display only, never a decision
//!   answer (1)          NoticeAnswerState byte: 0x01 pending, 0x02 mine, 0x03 not mine
//!   device_id (1), device key (33)   only for a kind that names a key
//! ```
//!
//! Every field is decoded strictly; besides, at most one `ObservationFull`
//! record exists, the notices of one change share one answer state, the
//! `ObservationFull` record's version is attached to the observed set it
//! belongs to (a set below the cap with such a record is refused), and the
//! anchor is decoded against the observed set (every key of T held as
//! revoked, the own key held, the marks consistent with it). A record that
//! fails is local corruption: [`OwnDeviceError::ObservedSetMalformed`] (for the
//! set and the anchor) or [`OwnDeviceError::OwnDeviceNoticesMalformed`], which
//! the SDK reports as an own record that does not verify
//! (`SdkError::OwnRecordInvalid`, ADR 0027 sections 2.4 and 2.6), never
//! skipped, and nothing is written over it. The single `ObservationFull` record is never duplicated: a
//! higher list version sets it back to `pending` with that version and a new
//! change id.

use pigeon_crypto::account::AccountId;
use pigeon_crypto::identity_records::device_list::observation::anchor::OwnDeviceAnchor;
use pigeon_crypto::identity_records::device_list::observation::notice::{
    NoticeAnswer, NoticeAnswerState, OwnDeviceNoticeKind,
};
use pigeon_crypto::identity_records::device_list::observation::observed_set::ObservedSet;
use pigeon_crypto::identity_records::device_list::observation::transition::ObservedTransition;

use crate::database::{Database, RecordWriter, Transaction};
use crate::error::{OwnDeviceError, StoreError};

mod codec;
mod stored;

use self::codec::{MAX_NOTICES, Notices};
pub use self::stored::{ChangeId, NoticeId, StoredNotice};

/// The name of the observed set record.
const OBSERVED_SET_RECORD: &str = "own.observed_set.v1";
/// The name of the notices record.
const NOTICES_RECORD: &str = "own.device_list_notices.v1";
/// The name of the anchor record.
const ANCHOR_RECORD: &str = "own.observation_anchor.v1";

/// The observed set of the profile's own account `account_id`, with the
/// version the `ObservationFull` record stores; the empty set when nothing
/// was observed yet. The anchor stored with it is checked too.
///
/// # Errors
///
/// [`OwnDeviceError::ObservedSetMalformed`] for a set or an anchor that is not
/// canonical, an anchor that does not match the set, or one of the two
/// without the other; [`OwnDeviceError::OwnDeviceNoticesMalformed`],
/// [`StoreError::Sqlite`].
pub fn load_observed_set(
    database: &Database,
    account_id: &AccountId,
) -> Result<ObservedSet, StoreError> {
    Ok(observation_on(database, account_id)?.0)
}

/// As [`load_observed_set`], inside a [`Transaction`] (it sees the
/// transaction's own writes).
///
/// # Errors
///
/// As [`load_observed_set`].
pub fn load_observed_set_in(
    transaction: &Transaction<'_>,
    account_id: &AccountId,
) -> Result<ObservedSet, StoreError> {
    Ok(observation_on(transaction, account_id)?.0)
}

/// The anchor of the profile's own account `account_id` (own key, listing id
/// L, baseline tombstone set T), strictly decoded against the observed set
/// stored with it: the input of every observation step after the baseline.
/// `None` while nothing was observed yet.
///
/// # Errors
///
/// As [`load_observed_set`].
pub fn load_own_anchor(
    database: &Database,
    account_id: &AccountId,
) -> Result<Option<OwnDeviceAnchor>, StoreError> {
    Ok(observation_on(database, account_id)?.1)
}

/// As [`load_own_anchor`], inside a [`Transaction`].
///
/// # Errors
///
/// As [`load_observed_set`].
pub fn load_own_anchor_in(
    transaction: &Transaction<'_>,
    account_id: &AccountId,
) -> Result<Option<OwnDeviceAnchor>, StoreError> {
    Ok(observation_on(transaction, account_id)?.1)
}

/// Every notice, answered ones included, in ascending notice id order.
///
/// # Errors
///
/// [`OwnDeviceError::OwnDeviceNoticesMalformed`], [`StoreError::Sqlite`].
pub fn notices(database: &Database) -> Result<Vec<StoredNotice>, StoreError> {
    Ok(notices_on(database)?.stored)
}

/// The notices still pending, in ascending notice id order: what the SDK
/// reports at every unlock, before any network request (ADR 0027 section 2.4).
///
/// # Errors
///
/// As [`notices`].
pub fn pending_notices(database: &Database) -> Result<Vec<StoredNotice>, StoreError> {
    Ok(notices(database)?
        .into_iter()
        .filter(|stored| stored.answer == NoticeAnswerState::Pending)
        .collect())
}

/// Commits `transition` in its own transaction; see [`commit_in`].
///
/// # Errors
///
/// As [`commit_in`].
pub fn commit(
    database: &Database,
    transition: &ObservedTransition,
    raised_at_unix_seconds: u64,
) -> Result<Option<ChangeId>, StoreError> {
    database.transaction(|transaction| commit_in(transaction, transition, raised_at_unix_seconds))
}

/// Commits one observation step inside `transaction`: if the stored observed
/// set (with its `ObservationFull` version) is still exactly
/// [`ObservedTransition::previous`] and the stored anchor is
/// [`ObservedTransition::anchor`], writes the new set and appends its notices
/// under one new change id, which it returns (`None` when the step raised no
/// notice). A baseline transition (its previous set is empty) commits only
/// while nothing is stored, and writes its anchor with the first set. A
/// transition that changes nothing writes nothing but is still checked
/// against the stored set and anchor.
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
/// 2.4, which the observation step cannot reach;
/// [`OwnDeviceError::OwnDeviceNoticesMalformed`], [`StoreError::Sqlite`].
pub fn commit_in(
    transaction: &Transaction<'_>,
    transition: &ObservedTransition,
    raised_at_unix_seconds: u64,
) -> Result<Option<ChangeId>, StoreError> {
    let stored_notices = transaction.get(NOTICES_RECORD)?;
    let mut notices = stored_notices
        .as_deref()
        .map(|record| Notices::decode(record))
        .transpose()?
        .unwrap_or_default();
    let previous = transition.previous();
    let is_baseline = previous.is_empty();
    let expected_set = (!is_baseline).then(|| previous.to_bytes());
    let anchor = transition.anchor().to_bytes();
    let expected_anchor = (!is_baseline).then_some(anchor.as_slice());
    let stored_set = transaction.get(OBSERVED_SET_RECORD)?;
    let stored_anchor = transaction.get(ANCHOR_RECORD)?;
    if stored_set.as_deref().map(Vec::as_slice) != expected_set.as_deref()
        || stored_anchor.as_deref().map(Vec::as_slice) != expected_anchor
        || notices.observation_full_version() != previous.observation_full_version()
    {
        return Err(StoreError::OwnDevice(OwnDeviceError::ObservedSetChanged));
    }
    if transition.changes_nothing() {
        return Ok(None);
    }
    if is_baseline {
        write(
            transaction,
            ANCHOR_RECORD,
            None,
            &anchor,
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
    if transition.notices().is_empty() {
        return Ok(None);
    }
    let change_id = append(&mut notices, transition, raised_at_unix_seconds)?;
    write(
        transaction,
        NOTICES_RECORD,
        stored_notices.as_deref().map(Vec::as_slice),
        &notices.encode(),
        StoreError::OwnDevice(OwnDeviceError::ObservedSetChanged),
    )?;
    Ok(Some(change_id))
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
/// [`StoreError::Sqlite`].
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
    reader: &impl RecordWriter,
    transition: &ObservedTransition,
) -> Result<bool, StoreError> {
    let set = reader.get(OBSERVED_SET_RECORD)?;
    let anchor = reader.get(ANCHOR_RECORD)?;
    Ok(
        set.as_deref().map(Vec::as_slice) == Some(transition.observed().to_bytes().as_slice())
            && anchor.as_deref().map(Vec::as_slice)
                == Some(transition.anchor().to_bytes().as_slice()),
    )
}

/// Whether no anchor is stored (the profile has no baseline yet).
pub(crate) fn has_no_anchor(reader: &impl RecordWriter) -> Result<bool, StoreError> {
    Ok(reader.get(ANCHOR_RECORD)?.is_none())
}

/// Appends the notices of `transition` under the next change id; the
/// `ObservationFull` notice resets the one record instead of adding one.
fn append(
    notices: &mut Notices,
    transition: &ObservedTransition,
    raised_at_unix_seconds: u64,
) -> Result<ChangeId, StoreError> {
    let change_id = ChangeId(notices.next_change_id);
    notices.next_change_id = next(notices.next_change_id)?;
    for notice in transition.notices() {
        let stored = StoredNotice {
            notice_id: NoticeId(notices.next_notice_id),
            change_id,
            notice: *notice,
            list_version: transition.list_version(),
            raised_at_unix_seconds,
            answer: NoticeAnswerState::Pending,
        };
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
    if notices.stored.len() > MAX_NOTICES {
        return Err(StoreError::OwnDevice(OwnDeviceError::OwnDeviceNoticesFull));
    }
    Ok(change_id)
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
    writer: &impl RecordWriter,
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

fn notices_on(reader: &impl RecordWriter) -> Result<Notices, StoreError> {
    reader
        .get(NOTICES_RECORD)?
        .map(|record| Notices::decode(&record))
        .transpose()
        .map(Option::unwrap_or_default)
}

/// The stored observed set and its anchor, each strictly decoded, the
/// anchor against the set; both absent while nothing was observed.
fn observation_on(
    reader: &impl RecordWriter,
    account_id: &AccountId,
) -> Result<(ObservedSet, Option<OwnDeviceAnchor>), StoreError> {
    let full_version = notices_on(reader)?.observation_full_version();
    let observed = match reader.get(OBSERVED_SET_RECORD)? {
        Some(record) => ObservedSet::from_bytes(&record, account_id, full_version)
            .map_err(|_| StoreError::OwnDevice(OwnDeviceError::ObservedSetMalformed))?,
        None if full_version.is_none() => ObservedSet::empty(*account_id),
        None => return Err(StoreError::OwnDevice(OwnDeviceError::ObservedSetMalformed)),
    };
    let anchor = match (observed.is_empty(), reader.get(ANCHOR_RECORD)?) {
        (true, None) => None,
        (false, Some(record)) => Some(
            OwnDeviceAnchor::from_bytes(&record, &observed)
                .map_err(|_| StoreError::OwnDevice(OwnDeviceError::ObservedSetMalformed))?,
        ),
        (true, Some(_)) | (false, None) => {
            return Err(StoreError::OwnDevice(OwnDeviceError::ObservedSetMalformed));
        }
    };
    Ok((observed, anchor))
}

#[cfg(test)]
mod codec_tests;
