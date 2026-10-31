// SPDX-License-Identifier: AGPL-3.0-only
//! The names of intro blobs and the list a confirm carries (ADR 0025 §2.8.3,
//! "The confirm").
//!
//! A name is the `SHA-256` of the blob bytes. `pigeon-crypto` computes it (no
//! cryptography here, ADR 0004); this module fixes its length and the rules of
//! a confirm list: 1 to [`MAX_GET_BLOBS`] names in strictly ascending byte
//! order. Strict order makes the list canonical, so one set of names has one
//! encoding in the signed bytes, and it refuses a name given twice.

use std::fmt;

use super::{
    MailboxField, MailboxV1Error, exact,
    limits::{INTRO_BLOB_NAME_BYTES, MAX_GET_BLOBS},
};

/// The name of one intro blob: the `SHA-256` of its bytes (ADR 0025 §2.8.3).
/// Two identical blobs have the same name.
///
/// Public data, but `Debug` shows only the first four bytes, like the other
/// identifiers of this protocol.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IntroBlobName([u8; INTRO_BLOB_NAME_BYTES]);

impl IntroBlobName {
    /// Wraps 32 bytes.
    #[must_use]
    pub const fn new(bytes: [u8; INTRO_BLOB_NAME_BYTES]) -> Self {
        Self(bytes)
    }

    /// The raw bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; INTRO_BLOB_NAME_BYTES] {
        &self.0
    }

    pub(super) fn from_wire(bytes: &[u8]) -> Result<Self, MailboxV1Error> {
        exact(bytes, MailboxField::BlobName).map(Self)
    }
}

impl fmt::Debug for IntroBlobName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "IntroBlobName({:02x}{:02x}{:02x}{:02x}..)",
            self.0[0], self.0[1], self.0[2], self.0[3]
        )
    }
}

/// The names a `ConfirmLinkingIntro` deletes: 1 to [`MAX_GET_BLOBS`], in
/// strictly ascending byte order. A value of this type always holds those
/// rules, so the signed bytes built from it are canonical.
#[derive(Clone, PartialEq, Eq)]
pub struct IntroBlobNames(Vec<IntroBlobName>);

impl IntroBlobNames {
    /// Checks the rules of a confirm list.
    ///
    /// # Errors
    /// [`MailboxV1Error::ConfirmNameCount`] for no name or more than
    /// [`MAX_GET_BLOBS`]; [`MailboxV1Error::ConfirmNamesNotAscending`] when a
    /// name is not strictly greater than the one before it (a repeated name
    /// included).
    pub fn new(names: Vec<IntroBlobName>) -> Result<Self, MailboxV1Error> {
        if !(1..=MAX_GET_BLOBS).contains(&names.len()) {
            return Err(MailboxV1Error::ConfirmNameCount(names.len()));
        }
        if names.windows(2).any(|pair| pair[0] >= pair[1]) {
            return Err(MailboxV1Error::ConfirmNamesNotAscending);
        }
        Ok(Self(names))
    }

    /// The names, in ascending order.
    #[must_use]
    pub fn as_slice(&self) -> &[IntroBlobName] {
        &self.0
    }

    /// How many names: 1 to [`MAX_GET_BLOBS`].
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Always `false`: a list holds at least one name. Present for the
    /// `len_without_is_empty` lint.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Reads the names of a wire message: each exactly 32 bytes, then the
    /// list rules. Every name length is checked before the count, so an
    /// oversized list cannot hold a malformed name unnoticed.
    pub(super) fn from_wire(names: &[Vec<u8>]) -> Result<Self, MailboxV1Error> {
        let names = names
            .iter()
            .map(|name| IntroBlobName::from_wire(name))
            .collect::<Result<Vec<_>, _>>()?;
        Self::new(names)
    }
}

impl fmt::Debug for IntroBlobNames {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IntroBlobNames")
            .field("count", &self.0.len())
            .finish()
    }
}
