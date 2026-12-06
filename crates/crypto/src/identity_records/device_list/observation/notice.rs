// SPDX-License-Identifier: AGPL-3.0-only
//! The notices of ADR 0027 section 2.4: their kinds, their answer states and
//! the one-byte encoding of each, decoded strictly (one byte value per kind
//! and per state; any other value is refused, never mapped to a default).
//!
//! All of it is public data: a notice names a device key and its id, which
//! every verified `DeviceList` of the account already shows.

use super::error::ObservationError;
use crate::device::DeviceId;
use crate::device_auth::DeviceAuthPublicKey;

/// What changed in the account's `DeviceList` without this device making the
/// change (ADR 0027 section 2.4, table "Kind"). The byte of each kind is its
/// stored value and never changes.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub enum OwnDeviceNoticeKind {
    /// A key the observed set lacked arrived listed and is not this device's
    /// intended change: a device was added to the account. Byte `0x01`.
    DeviceAdded,
    /// A key the observed set lacked arrived revoked: a device was added and
    /// removed while this device did not see it. In aggregate form it names no
    /// key and carries the number n of such keys a list's `compacted_count`
    /// shows (ADR 0027 section 2.10 point 4). Byte `0x02`.
    DeviceAddedAndRemoved,
    /// A key other than the own key moved from listed to revoked. Byte `0x03`.
    SiblingRemoved,
    /// The own key moved to revoked, and that is not this device's intended
    /// change. Byte `0x04`.
    ThisDeviceRemoved,
    /// A verified list carries a displacing entry that its mark has not
    /// raised yet (ADR 0027 section 2.4), judged on that list alone against
    /// the fixed anchor (listing id L, baseline tombstone set T):
    ///
    /// - (a) a key larger in byte order than the own key, not revoked in that
    ///   list and not in T, under the listing id L;
    /// - (b) the own key under a device id d other than L (the notice names
    ///   the own key and d);
    /// - (c) the list lists the own key as not revoked and does not revoke a
    ///   key of T, which is absent from it or present and not revoked (the
    ///   notice names that key, under its id in the list, or under its id in
    ///   the observed set when the list lacks it; that id is display only).
    ///
    /// Each can make this device a standby key (ADR 0011 section 2.6, merge list, point 4)
    /// at whoever joins that list. (a) and (c) are raised at most once per
    /// key, (b) at most once per id d. Byte `0x05`.
    ThisDeviceDisplaced,
    /// The observed set is at its cap and a list above the stored version
    /// carried a key the set cannot hold (ADR 0027 section 2.6). It names no
    /// key. Byte `0x06`.
    ObservationFull,
}

impl OwnDeviceNoticeKind {
    /// The stored byte of the kind.
    #[must_use]
    pub const fn to_byte(self) -> u8 {
        match self {
            Self::DeviceAdded => 0x01,
            Self::DeviceAddedAndRemoved => 0x02,
            Self::SiblingRemoved => 0x03,
            Self::ThisDeviceRemoved => 0x04,
            Self::ThisDeviceDisplaced => 0x05,
            Self::ObservationFull => 0x06,
        }
    }

    /// The kind of a stored byte.
    ///
    /// # Errors
    ///
    /// [`ObservationError::UnknownNoticeKind`] for any byte that is not one
    /// of the six of [`Self::to_byte`].
    pub const fn from_byte(byte: u8) -> Result<Self, ObservationError> {
        match byte {
            0x01 => Ok(Self::DeviceAdded),
            0x02 => Ok(Self::DeviceAddedAndRemoved),
            0x03 => Ok(Self::SiblingRemoved),
            0x04 => Ok(Self::ThisDeviceRemoved),
            0x05 => Ok(Self::ThisDeviceDisplaced),
            0x06 => Ok(Self::ObservationFull),
            _ => Err(ObservationError::UnknownNoticeKind),
        }
    }

    /// Whether a notice of this kind made by [`OwnDeviceNotice::new`] names a
    /// key (every kind but [`Self::ObservationFull`]; the aggregate form of
    /// [`Self::DeviceAddedAndRemoved`] is made by
    /// [`OwnDeviceNotice::aggregate`]).
    #[must_use]
    pub const fn names_a_key(self) -> bool {
        !matches!(self, Self::ObservationFull)
    }
}

/// Where a notice stands (ADR 0027 section 2.4, "Not silently dismissable").
/// The byte of each state is its stored value and never changes.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum NoticeAnswerState {
    /// Not answered yet. Byte `0x01`.
    Pending,
    /// The user answered "I did this on another of my devices". Byte `0x02`.
    Mine,
    /// The user answered that they did not make the change. Byte `0x03`.
    NotMine,
}

impl NoticeAnswerState {
    /// The stored byte of the state.
    #[must_use]
    pub const fn to_byte(self) -> u8 {
        match self {
            Self::Pending => 0x01,
            Self::Mine => 0x02,
            Self::NotMine => 0x03,
        }
    }

    /// The state of a stored byte.
    ///
    /// # Errors
    ///
    /// [`ObservationError::UnknownAnswerState`] for any byte that is not one
    /// of the three of [`Self::to_byte`].
    pub const fn from_byte(byte: u8) -> Result<Self, ObservationError> {
        match byte {
            0x01 => Ok(Self::Pending),
            0x02 => Ok(Self::Mine),
            0x03 => Ok(Self::NotMine),
            _ => Err(ObservationError::UnknownAnswerState),
        }
    }
}

/// The user's answer to one change: the only way out of
/// [`NoticeAnswerState::Pending`] (ADR 0027 section 2.4). There is no
/// "dismiss": a pending notice stays pending until one of these is given,
/// or, under a floor, stays pending as one count of the aggregate notice
/// (ADR 0027 section 2.10 point 2).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum NoticeAnswer {
    /// "I did this on another of my devices."
    Mine,
    /// "I did not make this change": someone else holds the recovery seed.
    NotMine,
}

impl NoticeAnswer {
    /// The state a notice has after this answer.
    #[must_use]
    pub const fn state(self) -> NoticeAnswerState {
        match self {
            Self::Mine => NoticeAnswerState::Mine,
            Self::NotMine => NoticeAnswerState::NotMine,
        }
    }
}

/// One notice: its kind and, for every kind but `ObservationFull` and the
/// aggregate `DeviceAddedAndRemoved`, the key it names with the device id the
/// list gave it; the aggregate carries the number of keys instead. Public
/// data.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct OwnDeviceNotice {
    kind: OwnDeviceNoticeKind,
    key: Option<(DeviceId, DeviceAuthPublicKey)>,
    removed_count: Option<u32>,
}

impl OwnDeviceNotice {
    /// A notice of `kind` about `key` under `device_id`, or, for
    /// `ObservationFull`, about no key (`key` is `None`). The store rebuilds
    /// the notices it reads with this; only the observation step raises one.
    ///
    /// # Errors
    ///
    /// [`ObservationError::NoticeKeyMismatch`] unless `key` is present
    /// exactly when [`OwnDeviceNoticeKind::names_a_key`].
    pub const fn new(
        kind: OwnDeviceNoticeKind,
        key: Option<(DeviceId, DeviceAuthPublicKey)>,
    ) -> Result<Self, ObservationError> {
        if kind.names_a_key() == key.is_some() {
            Ok(Self {
                kind,
                key,
                removed_count: None,
            })
        } else {
            Err(ObservationError::NoticeKeyMismatch)
        }
    }

    /// The aggregate `DeviceAddedAndRemoved` of `removed_count` keys added and
    /// removed that this device never observed (ADR 0027 section 2.10 point
    /// 4): no key and no device id. The store rebuilds the notice it reads,
    /// and adds a new count to the pending one, with this.
    ///
    /// # Errors
    ///
    /// [`ObservationError::NoticeKeyMismatch`] for a count of 0 (no key).
    pub const fn aggregate(removed_count: u32) -> Result<Self, ObservationError> {
        match Self::removed_unseen(removed_count) {
            Some(notice) => Ok(notice),
            None => Err(ObservationError::NoticeKeyMismatch),
        }
    }

    /// The aggregate notice of `removed_count` keys, or `None` for 0.
    pub(super) const fn removed_unseen(removed_count: u32) -> Option<Self> {
        if removed_count == 0 {
            None
        } else {
            Some(Self {
                kind: OwnDeviceNoticeKind::DeviceAddedAndRemoved,
                key: None,
                removed_count: Some(removed_count),
            })
        }
    }

    /// A notice about a key: never `ObservationFull` (the callers in this
    /// module pass a keyed kind).
    pub(super) const fn about(
        kind: OwnDeviceNoticeKind,
        device_id: DeviceId,
        key: DeviceAuthPublicKey,
    ) -> Self {
        Self {
            kind,
            key: Some((device_id, key)),
            removed_count: None,
        }
    }

    /// The one `ObservationFull` notice.
    pub(super) const fn observation_full() -> Self {
        Self {
            kind: OwnDeviceNoticeKind::ObservationFull,
            key: None,
            removed_count: None,
        }
    }

    /// The kind.
    #[must_use]
    pub const fn kind(&self) -> OwnDeviceNoticeKind {
        self.kind
    }

    /// The key named and the device id the list gave it; `None` exactly for
    /// `ObservationFull` and the aggregate `DeviceAddedAndRemoved`.
    #[must_use]
    pub const fn key(&self) -> Option<(DeviceId, DeviceAuthPublicKey)> {
        self.key
    }

    /// The number n of keys an aggregate `DeviceAddedAndRemoved` counts (1 or
    /// more); `None` for every other notice.
    #[must_use]
    pub const fn removed_count(&self) -> Option<u32> {
        self.removed_count
    }
}
