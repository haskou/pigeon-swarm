// SPDX-License-Identifier: AGPL-3.0-only
//! The kind of a signed public record (ADR 0014 section 2.2).

use pigeon_proto::directory::RecordKind as ProtoRecordKind;

/// The kind of a signed record of an account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RecordKind {
    /// The `IdentityDoc`.
    IdentityDoc,
    /// The `DeviceList`.
    DeviceList,
    /// The `Profile`.
    Profile,
}

impl RecordKind {
    /// The kind as this crate holds it.
    pub(crate) const fn from_proto(kind: ProtoRecordKind) -> Self {
        match kind {
            ProtoRecordKind::IdentityDoc => Self::IdentityDoc,
            ProtoRecordKind::DeviceList => Self::DeviceList,
            ProtoRecordKind::Profile => Self::Profile,
        }
    }

    /// The kind as the wire holds it.
    pub(crate) const fn to_proto(self) -> ProtoRecordKind {
        match self {
            Self::IdentityDoc => ProtoRecordKind::IdentityDoc,
            Self::DeviceList => ProtoRecordKind::DeviceList,
            Self::Profile => ProtoRecordKind::Profile,
        }
    }
}

#[cfg(test)]
mod tests;
