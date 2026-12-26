// SPDX-License-Identifier: AGPL-3.0-only
//! The `HandleEntry` record (spec 3.6.4): its three strings, its signed bytes
//! and its one encoding, with the structural refusal steps 1 to 3 (size cap,
//! decode and canonical re-encode, exact lengths).
//!
//! Signed bytes: `domain || u8 kind || u8 len(name) || name || account_id (32)
//! || identity_public_key (33) || identity_pq_public_key (2 592) || u8
//! len(network_id) || network_id || u64 version (BE) || u64 published_at (BE)`.
//! The record is those bytes without the domain, then the `XEdDSA` signature
//! (64) and the ML-DSA-87 signature (4 627): no other framing, so one record
//! has one encoding and the cap is its exact maximum. The `kind` byte says what
//! the record is and for which index; it comes first and is checked before
//! anything after it is read (ADR 0011 section 2.2). Name rules, keys, the
//! account and both signatures are checked in `pigeon-crypto` (ADR 0004).

mod limits;

use std::fmt;

use crate::identity_records::{
    ACCOUNT_ID_BYTES, AccountPrefix, CLASSICAL_SIGNATURE_BYTES, IDENTITY_PQ_PUBLIC_KEY_BYTES,
    IDENTITY_PUBLIC_KEY_BYTES, NetworkId, POST_QUANTUM_SIGNATURE_BYTES, RecordSignature,
};
use crate::signing_domain::{Identity, SigningDomain};

pub use limits::{
    HANDLE_ENTRY_LIFETIME_SECONDS, HANDLE_SUFFIX_BYTES, MAX_HANDLE_ENTRY_ENCODED,
    MAX_HANDLE_ENTRY_SIGNED_BYTES, MAX_HANDLE_NAME_BYTES, MIN_HANDLE_NAME_BYTES, SECONDS_PER_DAY,
};

/// Signing domain of a `HandleEntry`, also the ML-DSA-87 context (spec 3.6.4,
/// ADR 0012 section 10.6, ADR 0001 section 2.3.1).
pub const HANDLE_ENTRY_DOMAIN: SigningDomain<Identity> =
    SigningDomain::new(b"pigeon.handle-entry.v1");
/// SHA-256 prefix of the full-handle index key (spec 3.6.4).
pub const HANDLE_INDEX_KEY_PREFIX: &[u8] = b"pigeon.handle-index-key.v1";
/// SHA-256 prefix of the name-only index key (spec 3.6.4).
pub const HANDLE_NAME_KEY_PREFIX: &[u8] = b"pigeon.handle-name-key.v1";

/// What a `HandleEntry` says (spec 3.6.4). The `kind` byte holds it together
/// with the [`HandleIndexKind`] the record is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandleKind {
    /// The account uses this name.
    Entry,
    /// The account no longer uses this name, a tombstone.
    Withdrawal,
}

/// Which of the two handle indexes a key belongs to (spec 3.6.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandleIndexKind {
    /// The full-handle index: name and suffix.
    FullHandle,
    /// The name-only index, for a search by bare name.
    Name,
}

// The closed list of `kind` bytes (ADR 0011 section 2.2). `0x01` and `0x02`
// named no index: they are retired, refused and never used again.

/// The `kind` byte of a record of `kind` for `index`.
const fn kind_byte(kind: HandleKind, index: HandleIndexKind) -> u8 {
    match (kind, index) {
        (HandleKind::Entry, HandleIndexKind::FullHandle) => 0x03,
        (HandleKind::Withdrawal, HandleIndexKind::FullHandle) => 0x04,
        (HandleKind::Entry, HandleIndexKind::Name) => 0x05,
        (HandleKind::Withdrawal, HandleIndexKind::Name) => 0x06,
    }
}

/// What a received `kind` byte names, `None` outside the closed list.
const fn from_kind_byte(byte: u8) -> Option<(HandleKind, HandleIndexKind)> {
    match byte {
        0x03 => Some((HandleKind::Entry, HandleIndexKind::FullHandle)),
        0x04 => Some((HandleKind::Withdrawal, HandleIndexKind::FullHandle)),
        0x05 => Some((HandleKind::Entry, HandleIndexKind::Name)),
        0x06 => Some((HandleKind::Withdrawal, HandleIndexKind::Name)),
        _ => None,
    }
}

/// The bytes of the `name` field: at most [`MAX_HANDLE_NAME_BYTES`], so its
/// length byte always holds. Whether they are a valid canonical name is
/// checked in `pigeon-crypto` (`handle::name::HandleName`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandleNameField(Vec<u8>);

impl HandleNameField {
    /// The field of `bytes`.
    ///
    /// # Errors
    ///
    /// [`HandleEntryEncodingError::NameLength`] for more than
    /// [`MAX_HANDLE_NAME_BYTES`] bytes.
    pub fn new(bytes: Vec<u8>) -> Result<Self, HandleEntryEncodingError> {
        if bytes.len() > MAX_HANDLE_NAME_BYTES {
            return Err(HandleEntryEncodingError::NameLength(bytes.len()));
        }
        Ok(Self(bytes))
    }

    /// The name bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// The signed fields of a `HandleEntry` (spec 3.6.4). Every field holds a
/// value its length prefix can carry, so the signed bytes and the encoding
/// cannot fail. Plain bytes: no key or account is checked here.
#[derive(Clone, PartialEq, Eq)]
pub struct HandleEntry {
    /// Entry or withdrawal.
    pub kind: HandleKind,
    /// The index the record is for: it is valid under that key only.
    pub index: HandleIndexKind,
    /// The canonical name (spec 3.6.3), checked by `pigeon-crypto`.
    pub name: HandleNameField,
    /// The account the name points to.
    pub account_id: [u8; ACCOUNT_ID_BYTES],
    /// The account's identity public key, canonical (checked by `pigeon-crypto`).
    pub identity_public_key: [u8; IDENTITY_PUBLIC_KEY_BYTES],
    /// The account's ML-DSA-87 identity public key, carried so a node with no
    /// `IdentityDoc` can check the second signature.
    pub identity_pq_public_key: Box<[u8; IDENTITY_PQ_PUBLIC_KEY_BYTES]>,
    /// The network the entry is published in.
    pub network_id: NetworkId,
    /// Counter per (`account_id`, `network_id`), one higher on every publication.
    pub version: u64,
    /// Unix time in seconds, set by the publishing device.
    pub published_at: u64,
}

impl HandleEntry {
    /// `domain || fields`: the exact bytes both signatures cover, rebuilt
    /// from the values (ADR 0011 section 2.2).
    #[must_use]
    pub fn signed_message(&self) -> Vec<u8> {
        [HANDLE_ENTRY_DOMAIN.as_bytes(), &self.signed_fields()].concat()
    }

    /// The signed fields in layout order, without the domain: the start of
    /// the encoding, and what `dual_sign` and `dual_verify` put after the
    /// domain.
    #[must_use]
    pub fn signed_fields(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(MAX_HANDLE_ENTRY_SIGNED_BYTES);
        out.push(kind_byte(self.kind, self.index));
        push_with_length(&mut out, self.name.as_bytes());
        out.extend_from_slice(&self.account_id);
        out.extend_from_slice(&self.identity_public_key);
        out.extend_from_slice(self.identity_pq_public_key.as_slice());
        push_with_length(&mut out, self.network_id.as_bytes());
        out.extend_from_slice(&self.version.to_be_bytes());
        out.extend_from_slice(&self.published_at.to_be_bytes());
        out
    }
}

/// No key bytes: the kind, the index, the account prefix, the network length and the counters.
impl fmt::Debug for HandleEntry {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HandleEntry")
            .field("kind", &self.kind)
            .field("index", &self.index)
            .field("name_len", &self.name.as_bytes().len())
            .field("account_id", &AccountPrefix(&self.account_id))
            .field("network_id_len", &self.network_id.as_bytes().len())
            .field("version", &self.version)
            .field("published_at", &self.published_at)
            .finish_non_exhaustive()
    }
}

/// A `HandleEntry` with its two signatures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedHandleEntry {
    /// The signed values.
    pub fields: HandleEntry,
    /// The `XEdDSA` and ML-DSA-87 signatures over `fields.signed_message()`.
    pub signature: RecordSignature,
}

impl SignedHandleEntry {
    /// The one encoding: the signed fields without the domain, then the
    /// `XEdDSA` signature, then the ML-DSA-87 signature.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.fields.signed_fields();
        out.extend_from_slice(self.signature.classical());
        out.extend_from_slice(self.signature.post_quantum().as_slice());
        out
    }

    /// Refusal steps 1 to 3 of spec 3.6.4: the size cap before any decoding,
    /// the decode with the `kind` byte checked first, every length exact, no
    /// byte left over, then the canonical re-encode.
    ///
    /// # Errors
    ///
    /// The first [`HandleEntryEncodingError`] the bytes hit.
    pub fn decode(bytes: &[u8]) -> Result<Self, HandleEntryEncodingError> {
        if bytes.len() > MAX_HANDLE_ENTRY_ENCODED {
            return Err(HandleEntryEncodingError::TooLarge(bytes.len()));
        }
        let mut reader = Reader(bytes);
        let first = reader.byte()?;
        let (kind, index) =
            from_kind_byte(first).ok_or(HandleEntryEncodingError::UnknownKind(first))?;
        let name_len = usize::from(reader.byte()?);
        let name = HandleNameField::new(reader.take(name_len)?.to_vec())?;
        let account_id = reader.array::<ACCOUNT_ID_BYTES>()?;
        let identity_public_key = reader.array::<IDENTITY_PUBLIC_KEY_BYTES>()?;
        let identity_pq_public_key = Box::new(reader.array::<IDENTITY_PQ_PUBLIC_KEY_BYTES>()?);
        let network_len = usize::from(reader.byte()?);
        let network_id = NetworkId::new(reader.take(network_len)?.to_vec())
            .map_err(|_| HandleEntryEncodingError::NetworkIdLength(network_len))?;
        let version = u64::from_be_bytes(reader.array()?);
        let published_at = u64::from_be_bytes(reader.array()?);
        let classical = reader.array::<CLASSICAL_SIGNATURE_BYTES>()?;
        let post_quantum = Box::new(reader.array::<POST_QUANTUM_SIGNATURE_BYTES>()?);
        if !reader.0.is_empty() {
            return Err(HandleEntryEncodingError::TrailingBytes(reader.0.len()));
        }
        let entry = Self {
            fields: HandleEntry {
                kind,
                index,
                name,
                account_id,
                identity_public_key,
                identity_pq_public_key,
                network_id,
                version,
                published_at,
            },
            signature: RecordSignature::new(classical, post_quantum),
        };
        // Step 2 (ADR 0011 section 2.2): the bytes are accepted only if they
        // are the encoding of the decoded values.
        if entry.encode() != bytes {
            return Err(HandleEntryEncodingError::NotCanonical);
        }
        Ok(entry)
    }
}

/// `out || u8 len(bytes) || bytes`; every caller passes a field whose type
/// bounds it to 255 bytes, and a longer one would be cut to keep the prefix true.
fn push_with_length(out: &mut Vec<u8>, bytes: &[u8]) {
    let length = u8::try_from(bytes.len()).unwrap_or(u8::MAX);
    out.push(length);
    out.extend_from_slice(&bytes[..usize::from(length)]);
}

/// Reads the layout front to back; a read past the end is `Truncated`.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, count: usize) -> Result<&'a [u8], HandleEntryEncodingError> {
        let (head, rest) = self
            .0
            .split_at_checked(count)
            .ok_or(HandleEntryEncodingError::Truncated)?;
        self.0 = rest;
        Ok(head)
    }

    fn byte(&mut self) -> Result<u8, HandleEntryEncodingError> {
        Ok(self.array::<1>()?[0])
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], HandleEntryEncodingError> {
        let mut array = [0; N];
        array.copy_from_slice(self.take(N)?);
        Ok(array)
    }
}

/// Why the bytes of a `HandleEntry` were refused before any cryptography.
/// Carries lengths and the `kind` byte only, never record content.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum HandleEntryEncodingError {
    /// More bytes than [`MAX_HANDLE_ENTRY_ENCODED`]; nothing was decoded.
    #[error("handle entry of {0} bytes exceeds the limit of {MAX_HANDLE_ENTRY_ENCODED} bytes")]
    TooLarge(usize),
    /// The bytes end inside a field.
    #[error("handle entry ends inside a field")]
    Truncated,
    /// A `kind` byte outside the closed list.
    #[error("handle entry kind {0:#04x} is not in the closed list")]
    UnknownKind(u8),
    /// A `name` longer than [`MAX_HANDLE_NAME_BYTES`].
    #[error("handle name of {0} bytes is longer than {MAX_HANDLE_NAME_BYTES} bytes")]
    NameLength(usize),
    /// An empty `network_id` (its length byte cannot say more than 255).
    #[error("network id of {0} bytes is outside 1 to 255 bytes")]
    NetworkIdLength(usize),
    /// Bytes after the ML-DSA-87 signature.
    #[error("{0} bytes after the end of the handle entry")]
    TrailingBytes(usize),
    /// The bytes are not the one encoding of the values they decode to.
    #[error("handle entry bytes are not in canonical form")]
    NotCanonical,
}

#[cfg(test)]
mod tests;
