// SPDX-License-Identifier: AGPL-3.0-only
//! The notices record and its strict decoding (layout in the module
//! documentation of `own_device_notices`). Pure functions, no I/O.

use pigeon_core::record::{LayoutError, RecordReader, RecordWriter};
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_crypto::identity_records::device_list::observation::notice::{
    NoticeAnswerState, OwnDeviceNotice, OwnDeviceNoticeKind,
};
use std::collections::{BTreeMap, HashMap};

use pigeon_proto::identity_records::{
    DEVICE_AUTH_PUBLIC_KEY_BYTES, MAX_DEVICE_ENTRIES, MAX_DEVICE_ID,
};
use pigeon_proto::mailbox_v1::limits::CURVE25519_KEY_TYPE;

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
        let mut out = RecordWriter::new(FORMAT);
        out.put_u64(self.next_notice_id);
        out.put_u64(self.next_change_id);
        // At most `MAX_NOTICES`, which fits a `u32` (the writers check it).
        out.put_u32(u32::try_from(self.stored.len()).unwrap_or(u32::MAX));
        for stored in &self.stored {
            out.put_u64(stored.notice_id.get());
            out.put_u64(stored.change_id.get());
            out.put_u8(stored.notice.kind().to_byte());
            out.put_u64(stored.list_version);
            out.put_u64(stored.raised_at_unix_seconds);
            out.put_u8(stored.answer.to_byte());
            match (stored.notice.key(), stored.notice.removed_count()) {
                (Some((device_id, key)), _) => {
                    out.put_u8(SUBJECT_KEY);
                    out.put_u8(device_id.get());
                    out.put(&key.serialize());
                }
                (None, Some(count)) => {
                    out.put_u8(SUBJECT_COUNT);
                    out.put_u32(count);
                }
                (None, None) => out.put_u8(SUBJECT_NONE),
            }
        }
        out.finish()
    }

    /// Reads a record back and checks every key it holds: the layout
    /// ([`RawNotices::parse`]), then each distinct key once
    /// ([`RawNotices::checked`]).
    pub(super) fn decode(record: &[u8]) -> Result<Self, StoreError> {
        RawNotices::parse(record)?.checked(|_| true)
    }
}

/// The subject of a notice as stored: its key still unchecked.
enum RawSubject {
    /// `ObservationFull`.
    None,
    /// A device id and the 33 bytes of a key.
    Key(DeviceId, [u8; DEVICE_AUTH_PUBLIC_KEY_BYTES]),
    /// The aggregate: the count of keys.
    Count(u32),
}

/// One notice whose layout was checked and whose key was not.
pub(super) struct RawNotice {
    notice_id: u64,
    change_id: u64,
    kind: OwnDeviceNoticeKind,
    list_version: u64,
    raised_at_unix_seconds: u64,
    answer: NoticeAnswerState,
    subject: RawSubject,
}

impl RawNotice {
    /// Whether the notice is still pending.
    pub(super) fn is_pending(&self) -> bool {
        self.answer == NoticeAnswerState::Pending
    }
}

/// A record whose layout and relations were checked (the first step of every read) and whose keys
/// were not (the second step, [`RawNotices::checked`]).
pub(super) struct RawNotices {
    next_notice_id: u64,
    next_change_id: u64,
    notices: Vec<RawNotice>,
}

impl RawNotices {
    /// The first step of a read: every check of the record except the check of a key for canonical
    /// form. It refuses anything [`Notices::encode`] would not have written or the writers would
    /// not have made (module documentation): the format, the ids and their order, the count, the
    /// kind, the answer, the subject (its device id and the length and type byte of its key) and the
    /// relations between the notices. It checks no key and makes no curve operation.
    pub(super) fn parse(record: &[u8]) -> Result<Self, StoreError> {
        let mut reader = RecordReader::open(record, FORMAT).map_err(layout)?;
        let next_notice_id = reader.u64().map_err(layout)?;
        let next_change_id = reader.u64().map_err(layout)?;
        let count = usize::try_from(reader.u32().map_err(layout)?).map_err(|_| malformed())?;
        // An empty record exists only once a deletion emptied it (ADR 0027
        // section 2.10 point 2): it keeps the next ids, so it was written
        // after a notice; a record that never held one is not stored.
        if count > MAX_NOTICES || (count == 0 && next_notice_id <= 1) {
            return Err(malformed());
        }
        let mut notices: Vec<RawNotice> = Vec::with_capacity(count);
        for _ in 0..count {
            let notice = read_notice(&mut reader, next_notice_id, next_change_id)?;
            let in_order = notices
                .last()
                .is_none_or(|last| last.notice_id < notice.notice_id);
            if !in_order {
                return Err(malformed());
            }
            notices.push(notice);
        }
        reader.finish().map_err(layout)?;
        let parsed = Self {
            next_notice_id,
            next_change_id,
            notices,
        };
        parsed.check_relations()?;
        Ok(parsed)
    }

    /// The version the single `ObservationFull` record stores, if it exists.
    pub(super) fn observation_full_version(&self) -> Option<u64> {
        self.notices
            .iter()
            .find(|notice| notice.kind == OwnDeviceNoticeKind::ObservationFull)
            .map(|notice| notice.list_version)
    }

    /// The second step of a read: the notices `wanted` selects, each with its key checked for
    /// canonical form. The same 33 bytes are checked once in this call, whatever number of notices
    /// name them, and a key of a notice that is not selected is not checked. The first key that
    /// fails refuses the read. No key leaves unchecked, and no check is kept for another call.
    pub(super) fn checked(
        self,
        wanted: impl Fn(&RawNotice) -> bool,
    ) -> Result<Notices, StoreError> {
        let mut checked_keys: HashMap<[u8; DEVICE_AUTH_PUBLIC_KEY_BYTES], DeviceAuthPublicKey> =
            HashMap::new();
        let mut stored = Vec::new();
        for raw in self.notices.into_iter().filter(|raw| wanted(raw)) {
            let notice = match raw.subject {
                RawSubject::None => OwnDeviceNotice::new(raw.kind, None),
                RawSubject::Count(count) => OwnDeviceNotice::aggregate(count),
                RawSubject::Key(device_id, bytes) => {
                    let key = if let Some(key) = checked_keys.get(&bytes) {
                        *key
                    } else {
                        let key = DeviceAuthPublicKey::from_serialized(&bytes)
                            .map_err(|_| malformed())?;
                        checked_keys.insert(bytes, key);
                        key
                    };
                    OwnDeviceNotice::new(raw.kind, Some((device_id, key)))
                }
            }
            .map_err(|_| malformed())?;
            stored.push(StoredNotice {
                notice_id: NoticeId(raw.notice_id),
                change_id: ChangeId(raw.change_id),
                notice,
                list_version: raw.list_version,
                raised_at_unix_seconds: raw.raised_at_unix_seconds,
                answer: raw.answer,
            });
        }
        Ok(Notices {
            next_notice_id: self.next_notice_id,
            next_change_id: self.next_change_id,
            stored,
        })
    }

    /// At most one `ObservationFull` record, at most one aggregate record, and
    /// one answer state per change (a change is answered as a whole), checked
    /// in one pass with a map from change id to state.
    fn check_relations(&self) -> Result<(), StoreError> {
        let full_records = self
            .notices
            .iter()
            .filter(|notice| notice.kind == OwnDeviceNoticeKind::ObservationFull)
            .count();
        let aggregate_records = self
            .notices
            .iter()
            .filter(|notice| matches!(notice.subject, RawSubject::Count(_)))
            .count();
        let mut state_of_change: BTreeMap<u64, NoticeAnswerState> = BTreeMap::new();
        let one_state_per_change = self.notices.iter().all(|notice| {
            *state_of_change
                .entry(notice.change_id)
                .or_insert(notice.answer)
                == notice.answer
        });
        if full_records <= 1 && aggregate_records <= 1 && one_state_per_change {
            Ok(())
        } else {
            Err(malformed())
        }
    }
}

/// One notice, with every field decoded strictly but its key.
fn read_notice(
    reader: &mut RecordReader<'_>,
    next_notice_id: u64,
    next_change_id: u64,
) -> Result<RawNotice, StoreError> {
    let notice_id = reader.u64().map_err(layout)?;
    let change_id = reader.u64().map_err(layout)?;
    if !(1..next_notice_id).contains(&notice_id) || !(1..next_change_id).contains(&change_id) {
        return Err(malformed());
    }
    let kind =
        OwnDeviceNoticeKind::from_byte(reader.u8().map_err(layout)?).map_err(|_| malformed())?;
    let list_version = reader.u64().map_err(layout)?;
    let raised_at_unix_seconds = reader.u64().map_err(layout)?;
    let answer =
        NoticeAnswerState::from_byte(reader.u8().map_err(layout)?).map_err(|_| malformed())?;
    let subject = match reader.u8().map_err(layout)? {
        SUBJECT_NONE if !kind.names_a_key() => RawSubject::None,
        SUBJECT_KEY if kind.names_a_key() => {
            let device_id = DeviceId::new(reader.u8().map_err(layout)?).map_err(|_| malformed())?;
            let bytes: [u8; DEVICE_AUTH_PUBLIC_KEY_BYTES] = reader
                .take(DEVICE_AUTH_PUBLIC_KEY_BYTES)
                .map_err(layout)?
                .try_into()
                .map_err(|_| malformed())?;
            // A record whose key has another type byte is refused by the layout, before any key is
            // checked.
            if bytes[0] != CURVE25519_KEY_TYPE {
                return Err(malformed());
            }
            RawSubject::Key(device_id, bytes)
        }
        SUBJECT_COUNT if kind == OwnDeviceNoticeKind::DeviceAddedAndRemoved => {
            match reader.u32().map_err(layout)? {
                0 => return Err(malformed()),
                count => RawSubject::Count(count),
            }
        }
        _ => return Err(malformed()),
    };
    Ok(RawNotice {
        notice_id,
        change_id,
        kind,
        list_version,
        raised_at_unix_seconds,
        answer,
        subject,
    })
}

/// Whether `stored` is the aggregate `DeviceAddedAndRemoved` record.
pub(super) const fn is_aggregate(stored: &StoredNotice) -> bool {
    stored.notice.removed_count().is_some()
}

const fn malformed() -> StoreError {
    StoreError::OwnDevice(OwnDeviceError::OwnDeviceNoticesMalformed)
}

/// Every layout refusal of the record is the one malformed error.
const fn layout(_: LayoutError) -> StoreError {
    malformed()
}
