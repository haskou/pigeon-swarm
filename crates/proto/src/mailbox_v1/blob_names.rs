// SPDX-License-Identifier: AGPL-3.0-only
//! The names of intro blobs, the digests of mailbox blobs, and the lists a
//! confirm carries (ADR 0025 §2.8.3, "The confirm"; ADR 0021 §2.7, §2.8).
//!
//! A name and a digest are both the `SHA-256` of the blob bytes.
//! `pigeon-crypto` computes them (no cryptography here, ADR 0004); this module
//! fixes their length and the rules of a confirm list: 1 to [`MAX_GET_BLOBS`]
//! values in strictly ascending byte order, one rule for both lists
//! ([`check_confirm_list`]). Strict order makes a list canonical, so one set
//! has one encoding in the signed bytes, and it refuses a value given twice.
//! The two lists are distinct types, so an intro confirm cannot carry the
//! digests of a mailbox or the other way round.

use std::fmt;

use super::{
    MailboxField, MailboxV1Error, exact,
    limits::{INTRO_BLOB_NAME_BYTES, MAILBOX_BLOB_DIGEST_BYTES, MAX_GET_BLOBS},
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
        check_confirm_list(&names)?;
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

/// The digest of one mailbox blob: the `SHA-256` of its bytes, the digest the
/// write proof of its `Put` signs (ADR 0021 §2.5). Two identical blobs have
/// the same digest.
///
/// Public data, but `Debug` shows only the first four bytes, like the other
/// identifiers of this protocol.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MailboxBlobDigest([u8; MAILBOX_BLOB_DIGEST_BYTES]);

impl MailboxBlobDigest {
    /// Wraps 32 bytes.
    #[must_use]
    pub const fn new(bytes: [u8; MAILBOX_BLOB_DIGEST_BYTES]) -> Self {
        Self(bytes)
    }

    /// The raw bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; MAILBOX_BLOB_DIGEST_BYTES] {
        &self.0
    }

    pub(super) fn from_wire(bytes: &[u8]) -> Result<Self, MailboxV1Error> {
        exact(bytes, MailboxField::BlobDigest).map(Self)
    }
}

impl fmt::Debug for MailboxBlobDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "MailboxBlobDigest({:02x}{:02x}{:02x}{:02x}..)",
            self.0[0], self.0[1], self.0[2], self.0[3]
        )
    }
}

/// The digests a `ConfirmMailbox` confirms: 1 to [`MAX_GET_BLOBS`], in
/// strictly ascending byte order. A value of this type always holds those
/// rules, so the signed bytes built from it are canonical.
#[derive(Clone, PartialEq, Eq)]
pub struct MailboxBlobDigests(Vec<MailboxBlobDigest>);

impl MailboxBlobDigests {
    /// Checks the rules of a confirm list.
    ///
    /// # Errors
    /// [`MailboxV1Error::ConfirmNameCount`] for no digest or more than
    /// [`MAX_GET_BLOBS`]; [`MailboxV1Error::ConfirmNamesNotAscending`] when a
    /// digest is not strictly greater than the one before it (a repeated
    /// digest included).
    pub fn new(digests: Vec<MailboxBlobDigest>) -> Result<Self, MailboxV1Error> {
        check_confirm_list(&digests)?;
        Ok(Self(digests))
    }

    /// The digests, in ascending order.
    #[must_use]
    pub fn as_slice(&self) -> &[MailboxBlobDigest] {
        &self.0
    }

    /// How many digests: 1 to [`MAX_GET_BLOBS`].
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Always `false`: a list holds at least one digest. Present for the
    /// `len_without_is_empty` lint.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Reads the digests of a wire message: each exactly 32 bytes, then the
    /// list rules. Every digest length is checked before the count.
    pub(super) fn from_wire(digests: &[Vec<u8>]) -> Result<Self, MailboxV1Error> {
        let digests = digests
            .iter()
            .map(|digest| MailboxBlobDigest::from_wire(digest))
            .collect::<Result<Vec<_>, _>>()?;
        Self::new(digests)
    }
}

impl fmt::Debug for MailboxBlobDigests {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MailboxBlobDigests")
            .field("count", &self.0.len())
            .finish()
    }
}

/// The one rule of a confirm list, for names and digests alike: 1 to
/// [`MAX_GET_BLOBS`] values (one page of a read, spec §4.5, ADR 0021 §2.12),
/// each strictly greater than the one before it.
fn check_confirm_list<T: Ord>(values: &[T]) -> Result<(), MailboxV1Error> {
    if !(1..=MAX_GET_BLOBS).contains(&values.len()) {
        return Err(MailboxV1Error::ConfirmNameCount(values.len()));
    }
    if values.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Err(MailboxV1Error::ConfirmNamesNotAscending);
    }
    Ok(())
}
