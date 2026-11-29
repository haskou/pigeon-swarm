// SPDX-License-Identifier: AGPL-3.0-only
//! The stored notice and its two local ids (ADR 0027 section 2.4; layout in
//! the module documentation of `own_device_notices`). Public data.

use pigeon_crypto::identity_records::device_list::observation::notice::{
    NoticeAnswerState, OwnDeviceNotice,
};

/// The local id of one notice. Public data.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct NoticeId(pub(super) u64);

impl NoticeId {
    /// The number.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// The local id of one change: every notice one commit raised shares it, and
/// the user answers a change as a whole. Public data.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct ChangeId(pub(super) u64);

impl ChangeId {
    /// A change id as a front end gives it back with an answer
    /// ([`super::answer`] refuses one that names no change).
    #[must_use]
    pub const fn new(id: u64) -> Self {
        Self(id)
    }

    /// The number.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// One stored notice (ADR 0027 section 2.4). Public data.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct StoredNotice {
    pub(super) notice_id: NoticeId,
    pub(super) change_id: ChangeId,
    pub(super) notice: OwnDeviceNotice,
    pub(super) list_version: u64,
    pub(super) raised_at_unix_seconds: u64,
    pub(super) answer: NoticeAnswerState,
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
    pub const fn notice(&self) -> &OwnDeviceNotice {
        &self.notice
    }

    /// The version of the list that carried it (for `ObservationFull`, the
    /// highest version that raised it).
    #[must_use]
    pub const fn list_version(&self) -> u64 {
        self.list_version
    }

    /// The local time it was raised, in Unix seconds: for display only, never
    /// used for a decision.
    #[must_use]
    pub const fn raised_at_unix_seconds(&self) -> u64 {
        self.raised_at_unix_seconds
    }

    /// For the aggregate `DeviceAddedAndRemoved` notice, which names no key
    /// (ADR 0027 section 2.10 point 4): the number n of keys added and removed
    /// that this device never observed; `None` for every other notice.
    #[must_use]
    pub const fn removed_count(&self) -> Option<u32> {
        self.notice.removed_count()
    }

    /// Where it stands.
    #[must_use]
    pub const fn answer(&self) -> NoticeAnswerState {
        self.answer
    }
}
