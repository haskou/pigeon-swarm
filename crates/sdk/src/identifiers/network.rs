// SPDX-License-Identifier: AGPL-3.0-only
//! The id of a network (ADR 0011 section 2.6.4).

use std::fmt;

use pigeon_proto::identity_records::NetworkId as ProtoNetworkId;

use crate::error::RecordEncodingCause;

/// The id of a network, 1 to 255 bytes, ordered byte-wise (the order of the `IdentityDoc`).
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NetworkId(ProtoNetworkId);

impl NetworkId {
    /// A network id from its bytes.
    ///
    /// # Errors
    /// [`RecordEncodingCause`] for an empty id or one over 255 bytes.
    pub fn new(bytes: Vec<u8>) -> Result<Self, RecordEncodingCause> {
        ProtoNetworkId::new(bytes)
            .map(Self)
            .map_err(RecordEncodingCause)
    }

    /// The public network.
    #[must_use]
    pub fn public() -> Self {
        Self(ProtoNetworkId::public())
    }

    /// Whether this is the public network, which no connection opens (ADR 0038 section 2.1).
    #[must_use]
    pub fn is_public(&self) -> bool {
        self.0.is_public()
    }

    /// The id bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }

    /// The id as this crate holds it.
    pub(crate) const fn from_proto(id: ProtoNetworkId) -> Self {
        Self(id)
    }

    /// The id as the lower crates hold it, borrowed.
    pub(crate) const fn as_proto(&self) -> &ProtoNetworkId {
        &self.0
    }
}

impl fmt::Debug for NetworkId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, formatter)
    }
}

#[cfg(test)]
mod tests;
