// SPDX-License-Identifier: AGPL-3.0-only
//! The layout of a sealed node key file and its refusals (ADR 0031 section
//! 5.2): `version 0x01 | kind | n | network id | nonce (12) | ciphertext (32) |
//! tag (16)`, exactly `63 + n` bytes, AAD `"pigeon.node.sealed-key.v1" ‖
//! version ‖ kind ‖ n ‖ network id`.
//!
//! The slot (the function's kind and the configured instance) decides, never
//! the header: one builder writes the header and the AAD from the slot, and the
//! reader refuses in this order, all before any AEAD work: over 319 bytes;
//! shorter than the header fields it names; a version outside `[1, 1]`; an
//! unknown kind; the reserved kind `0x04`; another kind than the slot's; an `n`
//! its kind does not allow; another `n` or network id than the slot's; a length
//! other than `63 + n`.

use super::{NodeInstance, NodeKeyFileError};
use crate::version_window::VersionWindow;

/// The format version this crate writes.
const VERSION: u8 = 0x01;
/// The versions this crate reads (ADR 0012 AG4): `[1, 1]`.
const VERSIONS: VersionWindow = VersionWindow::new::<VERSION, VERSION>();
/// The purpose string at the head of the AAD (ADR 0001 section 2.3.1).
const AAD_LABEL: &[u8] = b"pigeon.node.sealed-key.v1";
/// Length of version, kind and `n`.
const HEADER_FIXED_LEN: usize = 3;
/// Length of the sealed body: nonce (12) ‖ ciphertext (32) ‖ tag (16).
const BODY_LEN: usize = 60;
/// The most bytes a file can hold, plus one so that a trailing byte is seen:
/// 63 + 255 + 1 (ADR 0031 section 5.2).
pub(super) const READ_LIMIT: usize = HEADER_FIXED_LEN + BODY_LEN + 255 + 1;
// The platform reader reads up to this limit: every valid file whole plus one
// byte, so a longer file is never cut to a valid length (ADR 0031 section 5.2).
const _: () = assert!(READ_LIMIT == pigeon_platform::key_files::SEALED_FILE_READ_CAP);
/// The reserved kind of the per-network ML-DSA-87 node key.
const RESERVED_KIND: u8 = 0x04;

/// The kind byte of a file (ADR 0031 section 5.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    /// `0x01`: the Ed25519 identity seed.
    IdentitySeed,
    /// `0x02`: the node secret.
    NodeSecret,
    /// `0x03`: the `pnet` key; parsed and refused by the two slots of this
    /// module.
    Pnet,
}

impl Kind {
    /// The byte of the kind.
    const fn byte(self) -> u8 {
        match self {
            Self::IdentitySeed => 0x01,
            Self::NodeSecret => 0x02,
            Self::Pnet => 0x03,
        }
    }

    /// The kind of a header byte.
    fn of_byte(byte: u8) -> Result<Self, NodeKeyFileError> {
        match byte {
            0x01 => Ok(Self::IdentitySeed),
            0x02 => Ok(Self::NodeSecret),
            0x03 => Ok(Self::Pnet),
            RESERVED_KIND => Err(NodeKeyFileError::ReservedKind),
            _ => Err(NodeKeyFileError::UnknownKind),
        }
    }

    /// Whether a network id of `n` bytes is allowed for the kind: 0 to 255 for
    /// the identity seed and the node secret, 1 to 255 for the `pnet` key.
    const fn allows(self, n: usize) -> bool {
        match self {
            Self::IdentitySeed | Self::NodeSecret => true,
            Self::Pnet => n >= 1,
        }
    }
}

/// The slot a file is sealed for or opened in: its kind and its instance.
pub(super) struct Slot<'a> {
    kind: Kind,
    instance: &'a NodeInstance,
}

impl<'a> Slot<'a> {
    /// The slot of `kind` for `instance`.
    pub(super) const fn new(kind: Kind, instance: &'a NodeInstance) -> Self {
        Self { kind, instance }
    }

    /// `version ‖ kind ‖ n ‖ network id`, the one builder of the header and of
    /// the tail of the AAD.
    fn header(&self) -> Vec<u8> {
        let network_id = self.instance.network_id();
        // A `NetworkId` is 1 to 255 bytes (proto), the public instance 0; the
        // seal refuses a longer id, so the fallback is never written.
        let n = u8::try_from(network_id.len()).unwrap_or(u8::MAX);
        [&[VERSION, self.kind.byte(), n][..], network_id].concat()
    }

    /// `"pigeon.node.sealed-key.v1" ‖ header`, from the slot only.
    pub(super) fn aad(&self) -> Vec<u8> {
        let mut aad = AAD_LABEL.to_vec();
        aad.extend_from_slice(&self.header());
        aad
    }

    /// The whole file: the slot's header ‖ the sealed body.
    pub(super) fn file(&self, body: &[u8; BODY_LEN]) -> Vec<u8> {
        let mut file = self.header();
        file.extend_from_slice(body);
        file
    }

    /// The sealed body of `input` after every structural check, in the order
    /// of the module doc.
    pub(super) fn body_of<'b>(
        &self,
        input: &'b [u8],
    ) -> Result<&'b [u8; BODY_LEN], NodeKeyFileError> {
        if input.len() > READ_LIMIT {
            return Err(NodeKeyFileError::TooLong);
        }
        let Some(([version, kind, n], rest)) = input.split_first_chunk::<HEADER_FIXED_LEN>() else {
            return Err(NodeKeyFileError::Truncated);
        };
        let n = usize::from(*n);
        let Some((network_id, body)) = rest.split_at_checked(n) else {
            return Err(NodeKeyFileError::Truncated);
        };
        VERSIONS.check(
            *version,
            NodeKeyFileError::UnsupportedVersion,
            NodeKeyFileError::UnsupportedVersion,
        )?;
        let kind = Kind::of_byte(*kind)?;
        if kind != self.kind {
            return Err(NodeKeyFileError::KindMismatch);
        }
        if !kind.allows(n) {
            return Err(NodeKeyFileError::NetworkIdNotAllowed);
        }
        if network_id != self.instance.network_id() {
            return Err(NodeKeyFileError::NetworkMismatch);
        }
        <&[u8; BODY_LEN]>::try_from(body).map_err(|_| NodeKeyFileError::WrongLength)
    }
}

#[cfg(test)]
mod tests;
