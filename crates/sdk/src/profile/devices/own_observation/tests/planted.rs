// SPDX-License-Identifier: AGPL-3.0-only
//! The one encoder of the stored notices record that the tests of this crate plant (layout in the
//! module documentation of `own_device_notices` in `pigeon-store`): a test that needs a record
//! that no commit of the observation step would leave, such as a full one or one with a kind of
//! each, writes it here.

use pigeon_crypto::identity_records::device_list::observation::notice::{
    NoticeAnswerState, OwnDeviceNoticeKind,
};

use super::NOW_SECONDS;

/// What a planted notice names.
pub(crate) enum PlantedSubject {
    /// Nothing: the subject of `ObservationFull`.
    Nothing,
    /// A device id and the 33 bytes of its key.
    Key { device_id: u8, key: [u8; 33] },
    /// The aggregate `DeviceAddedAndRemoved`: how many keys it counts.
    Count(u32),
}

/// One notice to plant. Its notice id is its place in the list, from 1, and its list version is
/// the change id plus one.
pub(crate) struct PlantedNotice {
    pub(crate) change: u64,
    pub(crate) kind: OwnDeviceNoticeKind,
    pub(crate) answer: NoticeAnswerState,
    pub(crate) subject: PlantedSubject,
}

/// The record of `planted`: the next ids follow the highest ones used.
pub(crate) fn notices_record(planted: &[PlantedNotice]) -> Vec<u8> {
    let next_change = planted
        .iter()
        .map(|notice| notice.change)
        .max()
        .unwrap_or(0)
        + 1;
    let count = u32::try_from(planted.len()).unwrap();
    let mut record = vec![0x02];
    record.extend_from_slice(&(u64::from(count) + 1).to_be_bytes());
    record.extend_from_slice(&next_change.to_be_bytes());
    record.extend_from_slice(&count.to_be_bytes());
    for (index, notice) in planted.iter().enumerate() {
        record.extend_from_slice(&(u64::try_from(index).unwrap() + 1).to_be_bytes());
        record.extend_from_slice(&notice.change.to_be_bytes());
        record.push(notice.kind.to_byte());
        record.extend_from_slice(&(notice.change + 1).to_be_bytes());
        record.extend_from_slice(&NOW_SECONDS.to_be_bytes());
        record.push(notice.answer.to_byte());
        match &notice.subject {
            PlantedSubject::Nothing => record.push(0x00),
            PlantedSubject::Key { device_id, key } => {
                record.extend_from_slice(&[0x01, *device_id]);
                record.extend_from_slice(key);
            }
            PlantedSubject::Count(keys) => {
                record.push(0x02);
                record.extend_from_slice(&keys.to_be_bytes());
            }
        }
    }
    record
}
