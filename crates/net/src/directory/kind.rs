// SPDX-License-Identifier: AGPL-3.0-only
//! The closed list of record kinds a client may publish and fetch (ADR 0014
//! section 2.2, `RecordKind`).

use pigeon_proto::directory::wire;

/// A public record of an account. `kind` only chooses the decoder; the signing
/// domain of the record is the guard (ADR 0014 section 2.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordKind {
    /// The `IdentityDoc`.
    IdentityDoc,
    /// The `DeviceList`.
    DeviceList,
    /// The `Profile`.
    Profile,
}

impl RecordKind {
    /// The protobuf value.
    #[must_use]
    pub const fn to_wire(self) -> wire::RecordKind {
        match self {
            Self::IdentityDoc => wire::RecordKind::IdentityDoc,
            Self::DeviceList => wire::RecordKind::DeviceList,
            Self::Profile => wire::RecordKind::Profile,
        }
    }

    /// The kind of a protobuf integer. `None` for `UNSPECIFIED` and for a
    /// number that is not in the list: a new kind is a new protocol version,
    /// never a guess.
    #[must_use]
    pub fn from_wire(value: i32) -> Option<Self> {
        match wire::RecordKind::try_from(value).ok()? {
            wire::RecordKind::Unspecified => None,
            wire::RecordKind::IdentityDoc => Some(Self::IdentityDoc),
            wire::RecordKind::DeviceList => Some(Self::DeviceList),
            wire::RecordKind::Profile => Some(Self::Profile),
        }
    }
}
