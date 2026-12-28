// SPDX-License-Identifier: AGPL-3.0-only
//! The suffix of a full handle and the two storage keys of a `HandleEntry`
//! (spec 3.6.4):
//!
//! ```text
//! full-handle key = SHA-256("pigeon.handle-index-key.v1" || u8 len(name) || name || suffix (10))
//! name key        = SHA-256("pigeon.handle-name-key.v1" || u8 len(name) || name)
//! ```
//!
//! The suffix is the first 10 bytes of the `AccountId`. The name is always a
//! canonical [`HandleName`], so one handle has one key; the hash input is at
//! most 61 bytes (full-handle key) or 50 bytes (name key).

use pigeon_proto::directory::HandleIndexKind;
use pigeon_proto::directory::handle_limits::HANDLE_INDEX_KEY_BYTES;
use pigeon_proto::handle_entry::{
    HANDLE_INDEX_KEY_PREFIX, HANDLE_NAME_KEY_PREFIX, HANDLE_SUFFIX_BYTES,
};
use sha2::{Digest, Sha256};

use super::name::HandleName;
use crate::account::AccountId;

/// Length of an index key: a full SHA-256 output.
pub const HANDLE_INDEX_KEY_LEN: usize = HANDLE_INDEX_KEY_BYTES;

/// The suffix of `name#SUFFIX`: the first 10 bytes (80 bits) of the
/// `AccountId`. Public data. How it is written (Crockford base32) is a
/// display rule, not part of this value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct HandleSuffix([u8; HANDLE_SUFFIX_BYTES]);

impl HandleSuffix {
    /// The suffix of `account`.
    #[must_use]
    pub fn of(account: &AccountId) -> Self {
        let mut suffix = [0; HANDLE_SUFFIX_BYTES];
        suffix.copy_from_slice(&account.as_bytes()[..HANDLE_SUFFIX_BYTES]);
        Self(suffix)
    }

    /// The suffix a user typed or scanned, to look up a full handle.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; HANDLE_SUFFIX_BYTES]) -> Self {
        Self(bytes)
    }

    /// The 10 suffix bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; HANDLE_SUFFIX_BYTES] {
        &self.0
    }
}

/// Which of the two indexes a key belongs to (spec 3.6.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IndexKind {
    /// The full-handle index: name and suffix, for a lookup of `name#SUFFIX`.
    FullHandle,
    /// The name-only index, for a search by bare name.
    Name,
}

/// The index a wire kind names. The two impls are the one mapping between the
/// two lists, each an exhaustive match: a third kind fails to compile here.
impl From<HandleIndexKind> for IndexKind {
    fn from(kind: HandleIndexKind) -> Self {
        match kind {
            HandleIndexKind::FullHandle => Self::FullHandle,
            HandleIndexKind::Name => Self::Name,
        }
    }
}

/// The wire kind of an index.
impl From<IndexKind> for HandleIndexKind {
    fn from(kind: IndexKind) -> Self {
        match kind {
            IndexKind::FullHandle => Self::FullHandle,
            IndexKind::Name => Self::Name,
        }
    }
}

/// A storage key of a `HandleEntry`, with the index it belongs to. Public data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct HandleIndexKey {
    kind: IndexKind,
    hash: [u8; HANDLE_INDEX_KEY_LEN],
}

impl HandleIndexKey {
    /// The full-handle key of `name#suffix`.
    #[must_use]
    pub fn full_handle(name: &HandleName, suffix: &HandleSuffix) -> Self {
        Self {
            kind: IndexKind::FullHandle,
            hash: hash_name(HANDLE_INDEX_KEY_PREFIX, name, suffix.as_bytes()),
        }
    }

    /// The name-only key of `name`.
    #[must_use]
    pub fn name(name: &HandleName) -> Self {
        Self {
            kind: IndexKind::Name,
            hash: hash_name(HANDLE_NAME_KEY_PREFIX, name, &[]),
        }
    }

    /// The key of `name` of `account` in the index `kind`: what a record for
    /// that index is stored under.
    #[must_use]
    pub fn of(kind: IndexKind, name: &HandleName, account: &AccountId) -> Self {
        match kind {
            IndexKind::FullHandle => Self::full_handle(name, &HandleSuffix::of(account)),
            IndexKind::Name => Self::name(name),
        }
    }

    /// The key a record was sent or stored under, as received. A verifier
    /// compares it with the key it recomputes from the record, never trusts it.
    #[must_use]
    pub const fn received(kind: IndexKind, hash: [u8; HANDLE_INDEX_KEY_LEN]) -> Self {
        Self { kind, hash }
    }

    /// The index the key belongs to.
    #[must_use]
    pub const fn kind(&self) -> IndexKind {
        self.kind
    }

    /// The 32 key bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; HANDLE_INDEX_KEY_LEN] {
        &self.hash
    }
}

/// `SHA-256(prefix || u8 len(name) || name || tail)`: the one hashing body of
/// both keys. A canonical name is at most 24 bytes, so its length byte holds.
fn hash_name(prefix: &[u8], name: &HandleName, tail: &[u8]) -> [u8; HANDLE_INDEX_KEY_LEN] {
    let name = name.as_bytes();
    let name_length = u8::try_from(name.len()).unwrap_or(u8::MAX);
    #[cfg(feature = "test-support")]
    crate::work_count::record_hashed_bytes(prefix.len() + 1 + name.len() + tail.len());
    let mut hasher = Sha256::new();
    hasher.update(prefix);
    hasher.update([name_length]);
    hasher.update(name);
    hasher.update(tail);
    hasher.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(text: &str) -> HandleName {
        HandleName::from_canonical(text.as_bytes()).expect("canonical")
    }

    /// The hash inputs written out by hand, so the test does not reuse the
    /// code under test; SHA-256 itself comes from `sha2`.
    #[test]
    fn both_keys_hash_the_prefix_the_name_length_the_name_and_for_a_full_handle_the_suffix() {
        let suffix = HandleSuffix::from_bytes(*b"0123456789");
        let full_input = [
            b"pigeon.handle-index-key.v1".as_slice(),
            b"\x05alice0123456789",
        ];
        let name_input = [b"pigeon.handle-name-key.v1".as_slice(), b"\x05alice"];
        let full: [u8; 32] = Sha256::digest(full_input.concat()).into();
        let bare: [u8; 32] = Sha256::digest(name_input.concat()).into();
        let full_key = HandleIndexKey::full_handle(&name("alice"), &suffix);
        let name_key = HandleIndexKey::name(&name("alice"));
        assert_eq!(
            full_key,
            HandleIndexKey::received(IndexKind::FullHandle, full)
        );
        assert_eq!(name_key, HandleIndexKey::received(IndexKind::Name, bare));
        assert_eq!(full_key.as_bytes(), &full);
        assert_eq!(name_key.kind(), IndexKind::Name);
    }

    #[test]
    fn the_key_of_an_index_is_the_key_a_reader_of_that_index_makes() {
        let account = crate::mothers::account_keys_a().expect("account a");
        let id = account.account_id();
        assert_eq!(
            HandleIndexKey::of(IndexKind::FullHandle, &name("alice"), id),
            HandleIndexKey::full_handle(&name("alice"), &HandleSuffix::of(id))
        );
        assert_eq!(
            HandleIndexKey::of(IndexKind::Name, &name("alice"), id),
            HandleIndexKey::name(&name("alice"))
        );
    }

    #[test]
    fn the_same_bytes_under_the_other_index_are_another_key() {
        let key = HandleIndexKey::name(&name("alice"));
        assert_ne!(
            key,
            HandleIndexKey::received(IndexKind::FullHandle, *key.as_bytes())
        );
    }

    #[test]
    fn each_index_kind_maps_to_its_own_wire_kind_and_back() {
        for (index, wire) in [
            (IndexKind::FullHandle, HandleIndexKind::FullHandle),
            (IndexKind::Name, HandleIndexKind::Name),
        ] {
            assert_eq!(HandleIndexKind::from(index), wire);
            assert_eq!(IndexKind::from(wire), index);
        }
    }

    #[test]
    fn the_suffix_is_the_first_ten_bytes_of_the_account() {
        let account = crate::mothers::account_keys_a().expect("account a");
        let suffix = HandleSuffix::of(account.account_id());
        assert_eq!(suffix.as_bytes()[..], account.account_id().as_bytes()[..10]);
    }
}
