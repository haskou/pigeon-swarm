// SPDX-License-Identifier: AGPL-3.0-only
//! The notices record and its strict decoding (layout in the module
//! documentation of `own_device_notices`). Pure functions, no I/O.

use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_crypto::identity_records::device_list::observation::notice::{
    NoticeAnswerState, OwnDeviceNotice, OwnDeviceNoticeKind,
};
use std::collections::BTreeMap;

use pigeon_proto::identity_records::{
    DEVICE_AUTH_PUBLIC_KEY_BYTES, MAX_DEVICE_ENTRIES, MAX_DEVICE_ID,
};

use super::{ChangeId, NoticeId, StoredNotice};
use crate::error::{OwnDeviceError, StoreError};

/// Format byte of the record.
const FORMAT: u8 = 0x02;
/// Subject byte of a notice that names nothing (`ObservationFull`).
const SUBJECT_NONE: u8 = 0x00;
/// Subject byte of a notice that names a device id and a key.
const SUBJECT_KEY: u8 = 0x01;
/// Subject byte of the aggregate `DeviceAddedAndRemoved`: a count follows.
const SUBJECT_COUNT: u8 = 0x02;

/// The most notices a profile can hold (ADR 0027 section 2.4, "Bound"; no new
/// value): each of the at most [`MAX_DEVICE_ENTRIES`] observed keys raises at
/// most three, its entry (`DeviceAdded`, or `DeviceAddedAndRemoved`, entry
/// and removal in one), one `ThisDeviceDisplaced` (its mark, rule (a) or (c))
/// and its removal (`SiblingRemoved` or `ThisDeviceRemoved`); the own key's
/// `ThisDeviceDisplaced` of rule (b) is raised once per device id other than
/// its listing id, at most `MAX_DEVICE_ID - 1` = 126 instead of one, so 125
/// more; plus the single `ObservationFull` record and the single aggregate
/// `DeviceAddedAndRemoved` record (ADR 0027 section 2.10 point 4): 3 × 1 024 +
/// 125 + 1 + 1.
pub(super) const MAX_NOTICES: usize =
    3 * MAX_DEVICE_ENTRIES + (MAX_DEVICE_ID as usize - 1 - 1) + 1 + 1;

const _: () = assert!(MAX_NOTICES == 3_199);

/// Every notice of the profile and the next ids to give.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(super) struct Notices {
    pub(super) next_notice_id: u64,
    pub(super) next_change_id: u64,
    pub(super) stored: Vec<StoredNotice>,
}

impl Default for Notices {
    fn default() -> Self {
        Self {
            next_notice_id: 1,
            next_change_id: 1,
            stored: Vec::new(),
        }
    }
}

impl Notices {
    /// The single aggregate `DeviceAddedAndRemoved` record, if it exists.
    pub(super) fn aggregate_mut(&mut self) -> Option<&mut StoredNotice> {
        self.stored.iter_mut().find(|stored| is_aggregate(stored))
    }

    /// The version the single `ObservationFull` record stores, if it exists.
    pub(super) fn observation_full_version(&self) -> Option<u64> {
        self.stored
            .iter()
            .find(|stored| stored.notice.kind() == OwnDeviceNoticeKind::ObservationFull)
            .map(|stored| stored.list_version)
    }

    pub(super) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(FORMAT);
        out.extend_from_slice(&self.next_notice_id.to_be_bytes());
        out.extend_from_slice(&self.next_change_id.to_be_bytes());
        // At most `MAX_NOTICES`, which fits a `u32` (the writers check it).
        let count = u32::try_from(self.stored.len()).unwrap_or(u32::MAX);
        out.extend_from_slice(&count.to_be_bytes());
        for stored in &self.stored {
            out.extend_from_slice(&stored.notice_id.get().to_be_bytes());
            out.extend_from_slice(&stored.change_id.get().to_be_bytes());
            out.push(stored.notice.kind().to_byte());
            out.extend_from_slice(&stored.list_version.to_be_bytes());
            out.extend_from_slice(&stored.raised_at_unix_seconds.to_be_bytes());
            out.push(stored.answer.to_byte());
            match (stored.notice.key(), stored.notice.removed_count()) {
                (Some((device_id, key)), _) => {
                    out.push(SUBJECT_KEY);
                    out.push(device_id.get());
                    out.extend_from_slice(&key.serialize());
                }
                (None, Some(count)) => {
                    out.push(SUBJECT_COUNT);
                    out.extend_from_slice(&count.to_be_bytes());
                }
                (None, None) => out.push(SUBJECT_NONE),
            }
        }
        out
    }

    /// Reads a record back, refusing anything [`Self::encode`] would not have
    /// written or the writers would not have made (module documentation).
    pub(super) fn decode(record: &[u8]) -> Result<Self, StoreError> {
        let mut reader = Reader(record);
        if reader.byte()? != FORMAT {
            return Err(StoreError::OwnDevice(
                OwnDeviceError::OwnDeviceNoticesMalformed,
            ));
        }
        let next_notice_id = reader.u64()?;
        let next_change_id = reader.u64()?;
        let count = usize::try_from(reader.u32()?).map_err(|_| malformed())?;
        // An empty record exists only once a deletion emptied it (ADR 0027
        // section 2.10 point 2): it keeps the next ids, so it was written
        // after a notice; a record that never held one is not stored.
        if count > MAX_NOTICES || (count == 0 && next_notice_id <= 1) {
            return Err(malformed());
        }
        let mut notices: Vec<StoredNotice> = Vec::with_capacity(count);
        for _ in 0..count {
            let stored = read_notice(&mut reader, next_notice_id, next_change_id)?;
            let in_order = notices
                .last()
                .is_none_or(|last| last.notice_id < stored.notice_id);
            if !in_order {
                return Err(malformed());
            }
            notices.push(stored);
        }
        reader.finish()?;
        let decoded = Self {
            next_notice_id,
            next_change_id,
            stored: notices,
        };
        decoded.check_relations()?;
        Ok(decoded)
    }

    /// At most one `ObservationFull` record, at most one aggregate record, and
    /// one answer state per change (a change is answered as a whole), checked
    /// in one pass with a map from change id to state.
    fn check_relations(&self) -> Result<(), StoreError> {
        let full_records = self
            .stored
            .iter()
            .filter(|stored| stored.notice.kind() == OwnDeviceNoticeKind::ObservationFull)
            .count();
        let aggregate_records = self
            .stored
            .iter()
            .filter(|stored| is_aggregate(stored))
            .count();
        let mut state_of_change: BTreeMap<ChangeId, NoticeAnswerState> = BTreeMap::new();
        let one_state_per_change = self.stored.iter().all(|stored| {
            *state_of_change
                .entry(stored.change_id)
                .or_insert(stored.answer)
                == stored.answer
        });
        if full_records <= 1 && aggregate_records <= 1 && one_state_per_change {
            Ok(())
        } else {
            Err(malformed())
        }
    }
}

/// One notice, with every field decoded strictly.
fn read_notice(
    reader: &mut Reader<'_>,
    next_notice_id: u64,
    next_change_id: u64,
) -> Result<StoredNotice, StoreError> {
    let notice_id = reader.u64()?;
    let change_id = reader.u64()?;
    if !(1..next_notice_id).contains(&notice_id) || !(1..next_change_id).contains(&change_id) {
        return Err(malformed());
    }
    let kind = OwnDeviceNoticeKind::from_byte(reader.byte()?).map_err(|_| malformed())?;
    let list_version = reader.u64()?;
    let raised_at_unix_seconds = reader.u64()?;
    let answer = NoticeAnswerState::from_byte(reader.byte()?).map_err(|_| malformed())?;
    let notice = match reader.byte()? {
        SUBJECT_NONE => OwnDeviceNotice::new(kind, None),
        SUBJECT_KEY => {
            let device_id = DeviceId::new(reader.byte()?).map_err(|_| malformed())?;
            let key =
                DeviceAuthPublicKey::from_serialized(reader.take(DEVICE_AUTH_PUBLIC_KEY_BYTES)?)
                    .map_err(|_| malformed())?;
            OwnDeviceNotice::new(kind, Some((device_id, key)))
        }
        SUBJECT_COUNT if kind == OwnDeviceNoticeKind::DeviceAddedAndRemoved => {
            OwnDeviceNotice::aggregate(reader.u32()?)
        }
        _ => return Err(malformed()),
    }
    .map_err(|_| malformed())?;
    Ok(StoredNotice {
        notice_id: NoticeId(notice_id),
        change_id: ChangeId(change_id),
        notice,
        list_version,
        raised_at_unix_seconds,
        answer,
    })
}

/// Whether `stored` is the aggregate `DeviceAddedAndRemoved` record.
pub(super) const fn is_aggregate(stored: &StoredNotice) -> bool {
    stored.notice.removed_count().is_some()
}

const fn malformed() -> StoreError {
    StoreError::OwnDevice(OwnDeviceError::OwnDeviceNoticesMalformed)
}

/// Reads the fields front to back; every shortfall is the same error.
struct Reader<'record>(&'record [u8]);

impl<'record> Reader<'record> {
    fn take(&mut self, len: usize) -> Result<&'record [u8], StoreError> {
        let (taken, rest) = self.0.split_at_checked(len).ok_or_else(malformed)?;
        self.0 = rest;
        Ok(taken)
    }

    fn byte(&mut self) -> Result<u8, StoreError> {
        self.take(1)?.first().copied().ok_or_else(malformed)
    }

    fn u32(&mut self) -> Result<u32, StoreError> {
        Ok(u32::from_be_bytes(
            self.take(4)?.try_into().map_err(|_| malformed())?,
        ))
    }

    fn u64(&mut self) -> Result<u64, StoreError> {
        Ok(u64::from_be_bytes(
            self.take(8)?.try_into().map_err(|_| malformed())?,
        ))
    }

    /// Nothing may follow the last notice.
    fn finish(self) -> Result<(), StoreError> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(malformed())
        }
    }
}
