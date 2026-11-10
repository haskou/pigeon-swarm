// SPDX-License-Identifier: AGPL-3.0-only
//! The product reader refuses a test-cost wrap (ADR 0002 section 2.3,
//! amendment 2026-11-10): the public `WrappedRootKey::from_bytes`, and
//! `from_bytes_with_cost` with the production cost, refuse the header of the
//! test tuple (`m` = 64 MiB, `t` = 1, `p` = 4) with `MemoryBelowFloor` at the
//! read, before any allocation or Argon2 work: a read derives nothing.
//!
//! The wrap is built byte by byte in the layout of
//! `local_protection/format.rs`, so this binary derives no key; the unit test
//! `the_production_cost_refuses_a_test_cost_wrap` (in `local_protection::engine`)
//! makes the same check on a wrap the test-cost writer made.

use pigeon_crypto::error::LocalProtectionError;
use pigeon_crypto::kdf::cost::{KdfCost, test_cost};
use pigeon_crypto::kdf::{HeaderError, KdfError};
use pigeon_crypto::local_protection::WrappedRootKey;

/// A password-only wrap (format version 1, mode 0x03, kind 0x20, no flags)
/// whose 30-byte KDF header carries `m`, `t` and `p`, then a salt, a nonce and
/// a sealed root key with its tag.
fn password_only_wrap(memory_kib: u32, passes: u32, lanes: u32) -> Vec<u8> {
    let mut bytes = vec![1, 0x03, 0x20, 0x00, 1, 0x13];
    bytes.extend_from_slice(&memory_kib.to_le_bytes());
    bytes.extend_from_slice(&passes.to_le_bytes());
    bytes.extend_from_slice(&lanes.to_le_bytes());
    bytes.extend_from_slice(&[0x5a; 16]);
    bytes.extend_from_slice(&[0x11; 12]);
    bytes.extend_from_slice(&[0x22; 48]);
    bytes
}

#[test]
fn the_product_reader_refuses_a_test_cost_wrap() {
    let test_cost_wrap = password_only_wrap(65_536, 1, 4);
    let refused = Some(LocalProtectionError::Kdf(KdfError::Header(
        HeaderError::MemoryBelowFloor,
    )));
    assert_eq!(WrappedRootKey::from_bytes(&test_cost_wrap).err(), refused);
    assert_eq!(
        WrappedRootKey::from_bytes_with_cost(&test_cost_wrap, KdfCost::PRODUCTION).err(),
        refused
    );
    // The bytes are a well-formed test-cost wrap: the test reader takes them,
    // and the same layout at the product floor is read by the product reader.
    let read = WrappedRootKey::from_bytes_with_cost(&test_cost_wrap, test_cost::policy())
        .expect("a well-formed test-cost wrap");
    assert_eq!(read.to_bytes(), test_cost_wrap);
    let floor_wrap = password_only_wrap(262_144, 3, 4);
    let read = WrappedRootKey::from_bytes(&floor_wrap).expect("the same layout at the floor");
    assert_eq!(read.to_bytes(), floor_wrap);
}
