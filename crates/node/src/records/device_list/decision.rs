// SPDX-License-Identifier: AGPL-3.0-only
//! The decision for one received `DeviceList` (ADR 0014 sections 2.4, 2.5
//! steps 4 and 5, 2.9): a pure function of the stored row and the received
//! bytes. It reads and writes nothing; [`super::sqlite`] calls it inside the
//! transaction that re-read the row, so what it decides is what gets stored.

use pigeon_crypto::error::RecordError;
use pigeon_crypto::identity_records::AccountKeys;
use pigeon_crypto::identity_records::device_join::{AcceptOutcome, DeviceListJoin, StaleOutcome};
use pigeon_crypto::signature_gate::Slot;
use pigeon_proto::identity_records::{ACCOUNT_ID_BYTES, DeviceList, Signed};

use super::format::RecordFormat;
use super::ports::PublishOutcome;
use crate::records::RecordStoreError;
use crate::records::verification_gate::refused_or_busy;

/// What the store holds for one account.
#[derive(Debug, PartialEq)]
pub(super) struct StoredList {
    /// The bytes of the highest accepted list, served unchanged.
    pub(super) record: Vec<u8>,
    /// The join of every accepted list, with the learned tombstones.
    pub(super) join: DeviceListJoin,
    /// The ratchet of the row.
    pub(super) format: RecordFormat,
}

/// What a write changes in the row.
#[derive(Debug)]
pub(super) struct Change {
    /// The join to store.
    pub(super) join: DeviceListJoin,
    /// The new served bytes; `None` keeps the stored ones (a refused list
    /// is never stored).
    pub(super) record: Option<Vec<u8>>,
    /// The format to store.
    pub(super) format: RecordFormat,
}

/// The answer, and the change that goes with it (none for most refusals).
#[derive(Debug)]
pub(super) struct Verdict {
    pub(super) outcome: PublishOutcome,
    pub(super) change: Option<Change>,
}

impl Verdict {
    const fn answer(outcome: PublishOutcome) -> Self {
        Self {
            outcome,
            change: None,
        }
    }

    const fn learning(outcome: PublishOutcome, join: DeviceListJoin, format: RecordFormat) -> Self {
        Self {
            outcome,
            change: Some(Change {
                join,
                record: None,
                format,
            }),
        }
    }
}

/// What the cheap decode tells before the account's keys are looked up.
#[derive(Clone, Copy, Debug)]
pub(super) struct Header {
    pub(super) account_id: [u8; ACCOUNT_ID_BYTES],
    pub(super) version: u64,
}

/// Size cap, canonical decode and structure of a received list (ADR 0014
/// section 2.5 steps 1 and 2); no key form and no signature yet.
pub(super) fn peek(record: &[u8]) -> Result<Header, RecordError> {
    let signed = Signed::<DeviceList>::decode(record)?;
    Ok(Header {
        account_id: signed.fields.account_id,
        version: signed.fields.version,
    })
}

/// Decides what to answer and what to store for `record`, a list that `peek`
/// accepted (`header` is its result), against `stored`, the row as the
/// transaction read it. A signature is checked only through `slot` (the gated
/// entries of `pigeon-crypto`): above the floor always, at or below it only for
/// a list with a new tombstone (PS-397, spec 4.5).
///
/// # Errors
///
/// [`RecordStoreError::ImpossibleVerdict`] when the crypto layer answers
/// something the checks above exclude; [`RecordStoreError::VerificationsBusy`]
/// when the gate is full.
pub(super) fn decide(
    stored: Option<&StoredList>,
    record: &[u8],
    header: Header,
    keys: &AccountKeys,
    slot: &mut Slot<'_>,
) -> Result<Verdict, RecordStoreError> {
    let Some(stored) = stored else {
        return first_list(record, keys, slot);
    };
    let Some(format) = stored
        .format
        .ratchet(RecordFormat::of_received_device_list())
    else {
        return Ok(Verdict::answer(PublishOutcome::FormatRefused));
    };
    let floor = stored.join.version();
    if record == stored.record.as_slice() {
        return Ok(Verdict::answer(PublishOutcome::Identical {
            version: floor,
        }));
    }
    if header.version > floor {
        above_the_floor(stored, record, keys, format, slot)
    } else {
        at_or_below_the_floor(stored, record, keys, slot)
    }
}

/// The first list of an account: there is no floor and no join to conflict with.
fn first_list(
    record: &[u8],
    keys: &AccountKeys,
    slot: &mut Slot<'_>,
) -> Result<Verdict, RecordStoreError> {
    match DeviceListJoin::accept_gated(record, keys, None, slot) {
        Err(gated) => Ok(Verdict::answer(PublishOutcome::Invalid(refused_or_busy(
            gated,
        )?))),
        Ok(AcceptOutcome::Accepted(join)) => Ok(accepted(
            record,
            join,
            RecordFormat::of_received_device_list(),
        )),
        // Without a join nothing can be revived.
        Ok(AcceptOutcome::Conflict | AcceptOutcome::ConflictLearned(_)) => {
            Err(RecordStoreError::ImpossibleVerdict)
        }
    }
}

/// A list above the floor: accepted, or refused as `CONFLICT` while its
/// tombstones are learned (PS-343). A list found to be a `CONFLICT` holds its
/// permit too: the revival is found after the signatures (spec 4.5).
fn above_the_floor(
    stored: &StoredList,
    record: &[u8],
    keys: &AccountKeys,
    format: RecordFormat,
    slot: &mut Slot<'_>,
) -> Result<Verdict, RecordStoreError> {
    Ok(
        match DeviceListJoin::accept_gated(record, keys, Some(&stored.join), slot) {
            Err(gated) => Verdict::answer(PublishOutcome::Invalid(refused_or_busy(gated)?)),
            Ok(AcceptOutcome::Accepted(join)) => accepted(record, join, format),
            Ok(AcceptOutcome::Conflict) => Verdict::answer(PublishOutcome::Conflict),
            Ok(AcceptOutcome::ConflictLearned(join)) => {
                Verdict::learning(PublishOutcome::Conflict, join, stored.format)
            }
        },
    )
}

/// A list at or below the floor, an equal-version fork included: answered
/// `STALE`, and its new tombstones are learned (PS-318). The gate is asked only
/// for a list with a new tombstone, inside `learn_from_stale_gated`: a replay
/// takes no permit.
fn at_or_below_the_floor(
    stored: &StoredList,
    record: &[u8],
    keys: &AccountKeys,
    slot: &mut Slot<'_>,
) -> Result<Verdict, RecordStoreError> {
    let stale = PublishOutcome::Stale {
        current: stored.join.version(),
    };
    match DeviceListJoin::learn_from_stale_gated(record, keys, &stored.join, slot) {
        Err(gated) => Ok(Verdict::answer(PublishOutcome::Invalid(refused_or_busy(
            gated,
        )?))),
        Ok(StaleOutcome::NothingNew) => Ok(Verdict::answer(stale)),
        Ok(StaleOutcome::Learned(join)) => Ok(Verdict::learning(stale, join, stored.format)),
        // The version was compared with the same floor just above.
        Ok(StaleOutcome::NotStale) => Err(RecordStoreError::ImpossibleVerdict),
    }
}

/// An accepted list: stored as the served bytes, with the join that took it.
fn accepted(record: &[u8], join: DeviceListJoin, format: RecordFormat) -> Verdict {
    let version = join.version();
    Verdict {
        outcome: PublishOutcome::Accepted { version },
        change: Some(Change {
            join,
            record: Some(record.to_vec()),
            format,
        }),
    }
}
