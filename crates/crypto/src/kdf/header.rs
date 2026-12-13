// SPDX-License-Identifier: AGPL-3.0-only
//! The 30-byte KDF header and its strict reader window (ADR 0002 section 2.3).
//!
//! The header cannot be authenticated before it is used (its own parameters
//! derive the key that checks it), so it is validated before any allocation
//! or Argon2 work; the window is the set of values a v1 writer can produce.

use pigeon_crypto_primitives::password::{Cost, CostError};

use crate::kdf::HeaderError;

// The window of section 2.3 and the salt length have one definition, in the
// primitive layer that checks the cost (`pigeon_crypto_primitives::password`).
pub(crate) use pigeon_crypto_primitives::password::{
    LANES, MEMORY_CAP_KIB, MEMORY_FLOOR_KIB, MEMORY_STEP_KIB, PASSES, SALT_LEN,
};

/// `alg` 1: Argon2id v0x13 over the NFKC password, 32-byte output (section 2.3).
pub(crate) const ALG_ARGON2ID_NFKC_V1: u8 = 1;
/// The Argon2 version number 0x13 (section 2.3).
pub(crate) const ARGON2_VERSION_0X13: u8 = 0x13;
/// The encoded header is exactly 30 bytes (section 2.3).
pub(crate) const HEADER_LEN: usize = 30;

/// A validated KDF header. Not secret: it is the first part of the AAD.
///
/// The only constructors validate ([`KdfHeader::decode`],
/// [`KdfHeader::with_memory`]), so a value of this type is always inside the
/// reader window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct KdfHeader {
    memory_kib: u32,
    salt: [u8; SALT_LEN],
}

impl KdfHeader {
    /// A writer's header: `memory_kib` and a fresh `salt`.
    ///
    /// # Errors
    ///
    /// The [`HeaderError`] of the window when `memory_kib` is outside it.
    pub(crate) fn with_memory(memory_kib: u32, salt: [u8; SALT_LEN]) -> Result<Self, HeaderError> {
        check_memory(memory_kib)?;
        Ok(Self { memory_kib, salt })
    }

    /// Strict read of the 30 bytes; nothing is allocated, nothing derived.
    ///
    /// # Errors
    ///
    /// The first [`HeaderError`] of the window, checked in the order of the
    /// section 2.3 table (length first).
    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, HeaderError> {
        let bytes: &[u8; HEADER_LEN] = bytes.try_into().map_err(|_| HeaderError::Length)?;
        let [
            alg,
            version,
            m0,
            m1,
            m2,
            m3,
            t0,
            t1,
            t2,
            t3,
            p0,
            p1,
            p2,
            p3,
            salt @ ..,
        ] = *bytes;
        if alg != ALG_ARGON2ID_NFKC_V1 {
            return Err(HeaderError::Alg);
        }
        if version != ARGON2_VERSION_0X13 {
            return Err(HeaderError::Version);
        }
        let memory_kib = u32::from_le_bytes([m0, m1, m2, m3]);
        check_memory(memory_kib)?;
        if u32::from_le_bytes([t0, t1, t2, t3]) != PASSES {
            return Err(HeaderError::TimeNotFixed);
        }
        if u32::from_le_bytes([p0, p1, p2, p3]) != LANES {
            return Err(HeaderError::LanesNotFixed);
        }
        Ok(Self { memory_kib, salt })
    }

    /// The canonical 30 bytes: `alg`, `version`, `m`, `t`, `p` (little-endian
    /// `u32`), `salt`.
    pub(crate) fn encode(&self) -> [u8; HEADER_LEN] {
        let mut bytes = [0_u8; HEADER_LEN];
        bytes[0] = ALG_ARGON2ID_NFKC_V1;
        bytes[1] = ARGON2_VERSION_0X13;
        bytes[2..6].copy_from_slice(&self.memory_kib.to_le_bytes());
        bytes[6..10].copy_from_slice(&PASSES.to_le_bytes());
        bytes[10..14].copy_from_slice(&LANES.to_le_bytes());
        bytes[14..].copy_from_slice(&self.salt);
        bytes
    }

    /// `m` in KiB.
    pub(crate) const fn memory_kib(&self) -> u32 {
        self.memory_kib
    }

    /// The Argon2 salt.
    pub(crate) const fn salt(&self) -> &[u8; SALT_LEN] {
        &self.salt
    }
}

/// The `m` part of the window: 256 MiB to 1 GiB in 64 MiB steps, checked by
/// the cost of the primitive layer.
fn check_memory(memory_kib: u32) -> Result<(), HeaderError> {
    Cost::product(memory_kib)
        .map(|_| ())
        .map_err(|error| match error {
            CostError::BelowFloor => HeaderError::MemoryBelowFloor,
            CostError::AboveCap => HeaderError::MemoryAboveCap,
            CostError::NotStep => HeaderError::MemoryNotStep,
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SALT: [u8; SALT_LEN] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];

    fn raw(alg: u8, version: u8, m: u32, t: u32, p: u32) -> Vec<u8> {
        let mut bytes = vec![alg, version];
        bytes.extend_from_slice(&m.to_le_bytes());
        bytes.extend_from_slice(&t.to_le_bytes());
        bytes.extend_from_slice(&p.to_le_bytes());
        bytes.extend_from_slice(&SALT);
        bytes
    }

    /// ADR 0002 section 2.3, test `header_window_and_encoding`.
    #[test]
    fn header_window_and_encoding() {
        let floor = raw(1, 0x13, 262_144, 3, 4);
        let header = KdfHeader::decode(&floor).expect("the floor is inside the window");
        assert_eq!(header.encode().as_slice(), floor.as_slice());
        assert_eq!(header.memory_kib(), 262_144);
        assert_eq!(header.salt(), &SALT);
        // Every 64 MiB step from 256 MiB to 1 GiB is accepted.
        for m in (262_144..=1_048_576).step_by(65_536) {
            assert!(KdfHeader::decode(&raw(1, 0x13, m, 3, 4)).is_ok(), "{m}");
        }
        let cases = [
            (raw(2, 0x13, 262_144, 3, 4), HeaderError::Alg),
            (raw(0, 0x13, 262_144, 3, 4), HeaderError::Alg),
            (raw(1, 0x10, 262_144, 3, 4), HeaderError::Version),
            (raw(1, 0x13, 196_608, 3, 4), HeaderError::MemoryBelowFloor),
            (raw(1, 0x13, 0, 3, 4), HeaderError::MemoryBelowFloor),
            (raw(1, 0x13, 1_114_112, 3, 4), HeaderError::MemoryAboveCap),
            (raw(1, 0x13, u32::MAX, 3, 4), HeaderError::MemoryAboveCap),
            (raw(1, 0x13, 262_145, 3, 4), HeaderError::MemoryNotStep),
            (raw(1, 0x13, 300_000, 3, 4), HeaderError::MemoryNotStep),
            (raw(1, 0x13, 262_144, 2, 4), HeaderError::TimeNotFixed),
            (raw(1, 0x13, 262_144, 4, 4), HeaderError::TimeNotFixed),
            (raw(1, 0x13, 262_144, 3, 1), HeaderError::LanesNotFixed),
            (raw(1, 0x13, 262_144, 3, 8), HeaderError::LanesNotFixed),
        ];
        for (bytes, expected) in cases {
            assert_eq!(KdfHeader::decode(&bytes), Err(expected), "{bytes:02x?}");
        }
        assert_eq!(KdfHeader::decode(&floor[..29]), Err(HeaderError::Length));
        let mut long = floor.clone();
        long.push(0);
        assert_eq!(KdfHeader::decode(&long), Err(HeaderError::Length));
        assert_eq!(KdfHeader::decode(&[]), Err(HeaderError::Length));
    }

    #[test]
    fn a_writer_cannot_build_a_header_outside_the_window() {
        assert!(KdfHeader::with_memory(262_144, SALT).is_ok());
        assert_eq!(
            KdfHeader::with_memory(1024, SALT),
            Err(HeaderError::MemoryBelowFloor)
        );
        assert_eq!(
            KdfHeader::with_memory(2 * 1_048_576, SALT),
            Err(HeaderError::MemoryAboveCap)
        );
        assert_eq!(
            KdfHeader::with_memory(262_144 + 1024, SALT),
            Err(HeaderError::MemoryNotStep)
        );
    }
}
