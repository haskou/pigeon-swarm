// SPDX-License-Identifier: AGPL-3.0-only
//! The Argon2id cost policy of a password wrap: which 30-byte headers it reads,
//! which header it writes, whether it raises `m`, and how it derives `pw_key`
//! (ADR 0002 sections 2.3 to 2.5).
//!
//! [`KdfCost::PRODUCTION`] is the only value a product build can name; it
//! delegates byte for byte to `header`, `upgrade` and `derivation`. The one
//! other policy, the test cost (`test_cost`, ADR 0002 section 2.3), is compiled
//! only with the `test-support` feature and has no runtime selector: no
//! environment variable, configuration value, command-line flag, `Default`,
//! `Deserialize` or `FromStr` reaches it, and
//! `tools/dev/product-artifact-check.sh` fails a product artifact that holds
//! its symbols. The rules trait `CostRules` is crate-private, so no other crate
//! adds a policy. Notes: ADR 0002 section 2.12.2, `kdf/cost.rs`.

use std::time::Duration;

use pigeon_crypto_primitives::password::PwKey;
use pigeon_platform::memory::MemInfo;

use super::derivation::{check_free_memory, pw_key};
use super::header::{HEADER_LEN, KdfHeader, SALT_LEN};
use super::upgrade::plan_upgrade;
use super::{HeaderError, KdfError, RamPolicy, UnlockBudget};
use crate::password::Password;

#[cfg(feature = "test-support")]
pub mod test_cost;

/// The Argon2id cost policy that an unlock environment carries
/// (`UnlockEnvironment::kdf_cost`).
///
/// Only [`KdfCost::PRODUCTION`] exists in a product build. The type derives
/// `Clone` and `Copy` only: no `Default` (a policy is always named), no
/// `Debug` or `Display`, no `PartialEq`, and nothing that parses or
/// deserializes one.
#[derive(Clone, Copy)]
pub struct KdfCost(&'static dyn CostRules);

impl KdfCost {
    /// The product policy: the reader window, the writer and the raise of
    /// ADR 0002 sections 2.3 and 2.5, unchanged.
    pub const PRODUCTION: Self = Self(&ProductionCost);

    /// Strict read of the 30 header bytes under this policy; nothing is
    /// allocated, nothing derived.
    pub(crate) fn read_header(self, bytes: &[u8]) -> Result<PasswordHeader, HeaderError> {
        self.0.read_header(bytes)
    }

    /// The header of a new wrap asked at `requested_kib` (the floor, the `m`
    /// a re-wrap carries or a raised `m`) with a fresh `salt`.
    pub(crate) fn write_header(
        self,
        requested_kib: u32,
        salt: [u8; SALT_LEN],
    ) -> Result<PasswordHeader, HeaderError> {
        self.0.write_header(requested_kib, salt)
    }

    /// Step 2 of ADR 0002 section 2.4.1 alone, for a new wrap asked at
    /// `requested_kib`: the free-memory check a creation runs first, at the
    /// `m` this policy writes, against `memory`. Nothing is allocated or
    /// derived; an unknown reading passes.
    pub(crate) fn check_memory_for_new_wrap(
        self,
        requested_kib: u32,
        memory: Option<MemInfo>,
    ) -> Result<(), KdfError> {
        // The header is built only for the `m` this policy writes; its salt is
        // never used.
        let header = self.write_header(requested_kib, [0; SALT_LEN])?;
        check_free_memory(header.memory_kib(), memory, RamPolicy::Checked)
    }

    /// The raised `m` in KiB after an unlock or a "Strengthen now", or `None`.
    pub(crate) fn plan_raise(
        self,
        current_kib: u32,
        last_kdf_time: Duration,
        memory: Option<MemInfo>,
        pinned: bool,
        budget: UnlockBudget,
    ) -> Option<u32> {
        self.0
            .plan_raise(current_kib, last_kdf_time, memory, pinned, budget)
    }

    /// `pw_key` from `password` with the parameters of `header`.
    pub(crate) fn derive(
        self,
        password: &Password,
        header: &PasswordHeader,
        memory: Option<MemInfo>,
        policy: RamPolicy,
    ) -> Result<PwKey, KdfError> {
        self.0.derive(password, header, memory, policy)
    }
}

/// The rules of one cost policy. Crate-private, so the set of policies is
/// closed: the product one here and the gated test one in `test_cost`.
pub(crate) trait CostRules: Sync {
    /// Strict read of the 30 header bytes.
    fn read_header(&self, bytes: &[u8]) -> Result<PasswordHeader, HeaderError>;

    /// The header a write produces for a request of `requested_kib`.
    fn write_header(
        &self,
        requested_kib: u32,
        salt: [u8; SALT_LEN],
    ) -> Result<PasswordHeader, HeaderError>;

    /// The raise plan of ADR 0002 section 2.5.
    fn plan_raise(
        &self,
        current_kib: u32,
        last_kdf_time: Duration,
        memory: Option<MemInfo>,
        pinned: bool,
        budget: UnlockBudget,
    ) -> Option<u32>;

    /// The derivation of `pw_key` for a header this policy read or wrote.
    fn derive(
        &self,
        password: &Password,
        header: &PasswordHeader,
        memory: Option<MemInfo>,
        policy: RamPolicy,
    ) -> Result<PwKey, KdfError>;
}

/// The product policy of ADR 0002 sections 2.3 to 2.5.
struct ProductionCost;

impl CostRules for ProductionCost {
    fn read_header(&self, bytes: &[u8]) -> Result<PasswordHeader, HeaderError> {
        KdfHeader::decode(bytes).map(PasswordHeader::from_product)
    }

    fn write_header(
        &self,
        requested_kib: u32,
        salt: [u8; SALT_LEN],
    ) -> Result<PasswordHeader, HeaderError> {
        KdfHeader::with_memory(requested_kib, salt).map(PasswordHeader::from_product)
    }

    fn plan_raise(
        &self,
        current_kib: u32,
        last_kdf_time: Duration,
        memory: Option<MemInfo>,
        pinned: bool,
        budget: UnlockBudget,
    ) -> Option<u32> {
        plan_upgrade(current_kib, last_kdf_time, memory, pinned, budget)
    }

    fn derive(
        &self,
        password: &Password,
        header: &PasswordHeader,
        memory: Option<MemInfo>,
        policy: RamPolicy,
    ) -> Result<PwKey, KdfError> {
        derive_in_product_window(password, header, memory, policy)
    }
}

/// The product derivation: the header bytes are read again by the unchanged
/// [`KdfHeader::decode`], so a header outside the product window (a test-cost
/// header carried into a production environment) fails closed with its
/// [`HeaderError`] before any allocation or Argon2 work.
fn derive_in_product_window(
    password: &Password,
    header: &PasswordHeader,
    memory: Option<MemInfo>,
    policy: RamPolicy,
) -> Result<PwKey, KdfError> {
    let header = KdfHeader::decode(header.bytes())?;
    pw_key(password, &header, memory, policy)
}

/// The KDF header of a password wrap as a cost policy read or wrote it. Not
/// secret: it is the first part of the AAD.
///
/// The fields are private to this module and its `test_cost` child, so only
/// a policy makes one: the product one from a [`KdfHeader`] (always inside
/// the product window), the test one from the exact test tuple. `bytes` is
/// the one encoding of the header, the one the wrap stores and authenticates;
/// a derivation reads `t` and the salt from it again, under its policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PasswordHeader {
    bytes: [u8; HEADER_LEN],
    memory_kib: u32,
}

impl PasswordHeader {
    /// The header of a product-window [`KdfHeader`]: its canonical bytes and
    /// its `m`.
    fn from_product(header: KdfHeader) -> Self {
        Self {
            bytes: header.encode(),
            memory_kib: header.memory_kib(),
        }
    }

    /// The 30 bytes the wrap stores and puts first in its AAD.
    pub(crate) const fn bytes(&self) -> &[u8; HEADER_LEN] {
        &self.bytes
    }

    /// `m` in KiB.
    pub(crate) const fn memory_kib(&self) -> u32 {
        self.memory_kib
    }
}

#[cfg(test)]
mod tests {
    //! The product policy refuses the test tuple (ADR 0002 section 2.3,
    //! amendment 2026-11-10). Nothing here derives a key.

    use super::*;

    const SALT: [u8; SALT_LEN] = [9; SALT_LEN];

    fn raw(memory_kib: u32, passes: u32, lanes: u32) -> Vec<u8> {
        let mut bytes = vec![1, 0x13];
        bytes.extend_from_slice(&memory_kib.to_le_bytes());
        bytes.extend_from_slice(&passes.to_le_bytes());
        bytes.extend_from_slice(&lanes.to_le_bytes());
        bytes.extend_from_slice(&SALT);
        bytes
    }

    /// The test tuple and its two one-field
    /// neighbours are refused by the product reader, on `m` first, then on `t`.
    #[test]
    fn the_product_reader_refuses_the_test_tuple_on_memory_and_on_passes() {
        for (bytes, expected) in [
            (raw(16_384, 1, 4), HeaderError::MemoryBelowFloor),
            (raw(16_384, 3, 4), HeaderError::MemoryBelowFloor),
            (raw(262_144, 1, 4), HeaderError::TimeNotFixed),
        ] {
            assert_eq!(
                KdfCost::PRODUCTION.read_header(&bytes),
                Err(expected),
                "{bytes:02x?}"
            );
            assert_eq!(KdfHeader::decode(&bytes), Err(expected), "{bytes:02x?}");
        }
    }

    /// The product policy reads exactly what [`KdfHeader::decode`] reads, with
    /// the same bytes and `m`.
    #[test]
    fn the_product_reader_is_the_unchanged_header_window() {
        for memory_kib in (262_144..=1_048_576).step_by(65_536) {
            let bytes = raw(memory_kib, 3, 4);
            let header = KdfCost::PRODUCTION
                .read_header(&bytes)
                .expect("inside the product window");
            assert_eq!(header.bytes().as_slice(), bytes.as_slice());
            assert_eq!(header.memory_kib(), memory_kib);
        }
    }

    /// The product writer refuses every `m` the product window refuses, the
    /// test `m` included, and writes the canonical bytes of the floor.
    #[test]
    fn the_product_writer_stays_inside_the_product_window() {
        assert_eq!(
            KdfCost::PRODUCTION.write_header(16_384, SALT),
            Err(HeaderError::MemoryBelowFloor)
        );
        let floor = KdfCost::PRODUCTION
            .write_header(262_144, SALT)
            .expect("the floor");
        assert_eq!(floor.bytes().as_slice(), raw(262_144, 3, 4).as_slice());
    }
}
