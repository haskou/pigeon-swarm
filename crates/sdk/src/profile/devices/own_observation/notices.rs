// SPDX-License-Identifier: AGPL-3.0-only
//! The notices of the own `DeviceList` as the SDK hands them out (ADR 0027 section 2.4): the kinds,
//! the answers, the ids and the stored notice, each defined here and converted at the boundary
//! from the store and `pigeon-crypto`.
//!
//! The three enums are exhaustive on purpose: the answer is a decision the user takes about their
//! own devices, and a kind or state added later must break every caller that handles it, not fall
//! into a `_` arm. Each conversion lists every variant on both sides.

use pigeon_crypto::identity_records::device_list::observation::notice::{
    NoticeAnswer as CryptoNoticeAnswer, NoticeAnswerState as CryptoNoticeAnswerState,
    OwnDeviceNotice as CryptoOwnDeviceNotice, OwnDeviceNoticeKind as CryptoOwnDeviceNoticeKind,
};
use pigeon_store::own_device_notices::{
    ChangeId as StoreChangeId, NoticeId as StoreNoticeId, StoredNotice as StoreStoredNotice,
};

use crate::identifiers::{DeviceAuthPublicKey, DeviceId};

/// What changed in the account's `DeviceList` without this device making the change (ADR 0027
/// section 2.4, table "Kind").
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
#[expect(
    clippy::exhaustive_enums,
    reason = "a kind a caller must handle in full: a new one has to break every caller"
)]
pub enum OwnDeviceNoticeKind {
    /// A device was added to the account.
    DeviceAdded,
    /// A device was added and removed while this device did not see it.
    DeviceAddedAndRemoved,
    /// A key other than the own key moved from listed to revoked.
    SiblingRemoved,
    /// The own key moved to revoked, and that is not this device's intended change.
    ThisDeviceRemoved,
    /// Another key can take the place of this device's key at whoever joins the list.
    ThisDeviceDisplaced,
    /// The observed set is at its cap and a list carried a key it cannot hold.
    ObservationFull,
}

impl OwnDeviceNoticeKind {
    /// The kind as this crate holds it.
    pub(crate) const fn from_crypto(kind: CryptoOwnDeviceNoticeKind) -> Self {
        match kind {
            CryptoOwnDeviceNoticeKind::DeviceAdded => Self::DeviceAdded,
            CryptoOwnDeviceNoticeKind::DeviceAddedAndRemoved => Self::DeviceAddedAndRemoved,
            CryptoOwnDeviceNoticeKind::SiblingRemoved => Self::SiblingRemoved,
            CryptoOwnDeviceNoticeKind::ThisDeviceRemoved => Self::ThisDeviceRemoved,
            CryptoOwnDeviceNoticeKind::ThisDeviceDisplaced => Self::ThisDeviceDisplaced,
            CryptoOwnDeviceNoticeKind::ObservationFull => Self::ObservationFull,
        }
    }
}

/// The user's answer to one change: the only way out of [`NoticeAnswerState::Pending`] (ADR 0027
/// section 2.4). There is no "dismiss".
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[expect(
    clippy::exhaustive_enums,
    reason = "an answer the user gives about their own devices: a new one has to break every caller"
)]
pub enum NoticeAnswer {
    /// "I did this on another of my devices."
    Mine,
    /// "I did not make this change": someone else holds the recovery seed.
    NotMine,
}

impl NoticeAnswer {
    /// The answer as the lower crates hold it.
    pub(crate) const fn to_crypto(self) -> CryptoNoticeAnswer {
        match self {
            Self::Mine => CryptoNoticeAnswer::Mine,
            Self::NotMine => CryptoNoticeAnswer::NotMine,
        }
    }
}

/// Where a notice stands (ADR 0027 section 2.4, "Not silently dismissable").
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[expect(
    clippy::exhaustive_enums,
    reason = "a state a caller must handle in full: a new one has to break every caller"
)]
pub enum NoticeAnswerState {
    /// Not answered yet.
    Pending,
    /// The user answered "I did this on another of my devices".
    Mine,
    /// The user answered that they did not make the change.
    NotMine,
}

impl NoticeAnswerState {
    /// The state as this crate holds it.
    pub(crate) const fn from_crypto(state: CryptoNoticeAnswerState) -> Self {
        match state {
            CryptoNoticeAnswerState::Pending => Self::Pending,
            CryptoNoticeAnswerState::Mine => Self::Mine,
            CryptoNoticeAnswerState::NotMine => Self::NotMine,
        }
    }
}

/// The local id of one notice. Public data.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct NoticeId(StoreNoticeId);

impl NoticeId {
    /// The number.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0.get()
    }

    /// The id as this crate holds it.
    pub(crate) const fn from_store(id: StoreNoticeId) -> Self {
        Self(id)
    }
}

/// The local id of one change: every notice one commit raised shares it, and the user answers a
/// change as a whole. Public data.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct ChangeId(StoreChangeId);

impl ChangeId {
    /// A change id as a front end gives it back with an answer; an answer that names no change is
    /// refused ([`AnswerError::UnknownChange`](super::AnswerError::UnknownChange)).
    #[must_use]
    pub const fn new(id: u64) -> Self {
        Self(StoreChangeId::new(id))
    }

    /// The number.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0.get()
    }

    /// The id as this crate holds it.
    pub(crate) const fn from_store(id: StoreChangeId) -> Self {
        Self(id)
    }

    /// The id as the store holds it.
    pub(crate) const fn to_store(self) -> StoreChangeId {
        self.0
    }
}

/// One notice: its kind and, for every kind but `ObservationFull` and the aggregate
/// `DeviceAddedAndRemoved`, the key it names with the device id the list gave it; the aggregate
/// carries the number of keys instead. Public data.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct OwnDeviceNotice {
    kind: OwnDeviceNoticeKind,
    key: Option<(DeviceId, DeviceAuthPublicKey)>,
}

impl OwnDeviceNotice {
    /// The kind of the notice.
    #[must_use]
    pub const fn kind(&self) -> OwnDeviceNoticeKind {
        self.kind
    }

    /// The device id and the key the notice names; `None` for `ObservationFull` and for the
    /// aggregate `DeviceAddedAndRemoved`.
    #[must_use]
    pub const fn key(&self) -> Option<(DeviceId, DeviceAuthPublicKey)> {
        self.key
    }

    /// The notice as this crate holds it.
    fn from_crypto(notice: &CryptoOwnDeviceNotice) -> Self {
        Self {
            kind: OwnDeviceNoticeKind::from_crypto(notice.kind()),
            key: notice.key().map(|(id, key)| {
                (
                    DeviceId::from_crypto(id),
                    DeviceAuthPublicKey::from_crypto(key),
                )
            }),
        }
    }
}

/// One stored notice (ADR 0027 section 2.4). Public data.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct StoredNotice {
    notice_id: NoticeId,
    change_id: ChangeId,
    notice: OwnDeviceNotice,
    list_version: u64,
    raised_at_unix_seconds: u64,
    removed_count: Option<u32>,
    answer: NoticeAnswerState,
}

impl StoredNotice {
    /// The local notice id.
    #[must_use]
    pub const fn notice_id(&self) -> NoticeId {
        self.notice_id
    }

    /// The change it belongs to.
    #[must_use]
    pub const fn change_id(&self) -> ChangeId {
        self.change_id
    }

    /// The kind and the key it names.
    #[must_use]
    pub const fn notice(&self) -> OwnDeviceNotice {
        self.notice
    }

    /// The version of the list that carried it (for `ObservationFull`, the highest version that
    /// raised it).
    #[must_use]
    pub const fn list_version(&self) -> u64 {
        self.list_version
    }

    /// The local time it was raised, in Unix seconds: for display only, never used for a decision.
    #[must_use]
    pub const fn raised_at_unix_seconds(&self) -> u64 {
        self.raised_at_unix_seconds
    }

    /// For the aggregate `DeviceAddedAndRemoved` notice, which names no key: the number of keys
    /// added and removed that this device never observed; `None` for every other notice.
    #[must_use]
    pub const fn removed_count(&self) -> Option<u32> {
        self.removed_count
    }

    /// Where it stands.
    #[must_use]
    pub const fn answer(&self) -> NoticeAnswerState {
        self.answer
    }

    /// The notice as this crate holds it.
    pub(crate) fn from_store(stored: &StoreStoredNotice) -> Self {
        Self {
            notice_id: NoticeId::from_store(stored.notice_id()),
            change_id: ChangeId::from_store(stored.change_id()),
            notice: OwnDeviceNotice::from_crypto(stored.notice()),
            list_version: stored.list_version(),
            raised_at_unix_seconds: stored.raised_at_unix_seconds(),
            removed_count: stored.removed_count(),
            answer: NoticeAnswerState::from_crypto(stored.answer()),
        }
    }
}

#[cfg(test)]
mod tests;
