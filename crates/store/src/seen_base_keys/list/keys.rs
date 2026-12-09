// SPDX-License-Identifier: AGPL-3.0-only
//! The entries of the per-account list of seen base keys: [`BaseKeyEntry`], the key of a first
//! message with the prekey pair it was accepted with, and [`KeyList`], the entries of one list in
//! strictly ascending order. The stored form of a list is `list.rs`.

use pigeon_core::base_key_list::PrekeyPairIds;
use pigeon_crypto::session::seen_base_key::{BASE_KEY_BYTES, SeenBaseKey};

/// One base key a list holds: the key of a first message and the prekey pair it was accepted
/// with, which names its seen-base-key row. Public data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct BaseKeyEntry {
    signed_prekey_id: u32,
    kyber_prekey_id: u32,
    base_key: [u8; BASE_KEY_BYTES],
}

impl BaseKeyEntry {
    /// The entry of `key`.
    #[must_use]
    pub const fn of(key: &SeenBaseKey) -> Self {
        Self {
            signed_prekey_id: key.signed_prekey_id(),
            kyber_prekey_id: key.kyber_prekey_id(),
            base_key: *key.base_key(),
        }
    }

    /// An entry of any bytes, for the unit tests of this crate, which write forms a
    /// [`SeenBaseKey`] never has. Not compiled outside them; the tests of other crates build
    /// their entries with [`BaseKeyEntry::of`] from `SeenBaseKey::for_tests`.
    #[cfg(test)]
    pub(crate) const fn new_for_tests(
        signed_prekey_id: u32,
        kyber_prekey_id: u32,
        base_key: [u8; BASE_KEY_BYTES],
    ) -> Self {
        Self {
            signed_prekey_id,
            kyber_prekey_id,
            base_key,
        }
    }

    /// The entry a stored list holds, read back by the codec after the canonical checks.
    pub(super) const fn read_back(
        signed_prekey_id: u32,
        kyber_prekey_id: u32,
        base_key: [u8; BASE_KEY_BYTES],
    ) -> Self {
        Self {
            signed_prekey_id,
            kyber_prekey_id,
            base_key,
        }
    }

    /// The id of the signed prekey of the pair.
    #[must_use]
    pub const fn signed_prekey_id(&self) -> u32 {
        self.signed_prekey_id
    }

    /// The id of the Kyber prekey of the pair.
    #[must_use]
    pub const fn kyber_prekey_id(&self) -> u32 {
        self.kyber_prekey_id
    }

    /// The base key in its canonical 33-byte form.
    #[must_use]
    pub const fn base_key(&self) -> &[u8; BASE_KEY_BYTES] {
        &self.base_key
    }

    /// The prekey pair of the entry: the signed prekey id, then the Kyber prekey id.
    pub(super) const fn pair(&self) -> PrekeyPairIds {
        (self.signed_prekey_id, self.kyber_prekey_id)
    }
}

/// The base keys one account lists, strictly ascending. A value may hold more than the cap while
/// a caller decides on it: the writer refuses such a value and never stores it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct KeyList(Vec<BaseKeyEntry>);

impl KeyList {
    /// The list of `entries`, which the codec has checked to be strictly ascending.
    pub(super) const fn from_ascending(entries: Vec<BaseKeyEntry>) -> Self {
        Self(entries)
    }

    /// The entries, in ascending order.
    #[must_use]
    pub fn entries(&self) -> &[BaseKeyEntry] {
        &self.0
    }

    /// How many entries the list holds.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether the list holds nothing.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The list with `entry` added in its place; an entry the list holds already is kept once.
    #[must_use]
    pub fn with(mut self, entry: BaseKeyEntry) -> Self {
        if let Err(place) = self.0.binary_search(&entry) {
            self.0.insert(place, entry);
        }
        self
    }

    /// The list without the entries of the prekey pairs `dead`.
    #[must_use]
    pub(super) fn without_pairs(mut self, dead: &[PrekeyPairIds]) -> Self {
        self.0.retain(|entry| !dead.contains(&entry.pair()));
        self
    }
}
