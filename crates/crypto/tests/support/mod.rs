// SPDX-License-Identifier: AGPL-3.0-only
//! Helpers shared by the integration tests. Each test file uses a different
//! subset, hence the `dead_code` allowance.
#![allow(dead_code, reason = "each integration test uses a different subset")]

use std::fmt::Write as _;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pigeon_crypto::clock::Clock;
use pigeon_crypto::identity::IdentityPrivateKey;
use pigeon_crypto::seed::Seed;

/// ADR 0001 section 2.4 vector 1 seed. A test string, not an account.
pub const SEED_V1: &[u8; 64] = b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";
/// ADR 0001 section 2.4 vector 2 seed.
pub const SEED_V2: &[u8; 64] = b"zyxwvutsrqponmlkjihgfedcba9876543210zyxwvutsrqponmlkjihgfedcba98";
/// ADR 0001 section 2.4 vector 3 seed (all `0`).
pub const SEED_V3: &[u8; 64] = b"0000000000000000000000000000000000000000000000000000000000000000";

/// A clock that always reports the same instant.
pub struct FixedClock(pub SystemTime);

impl Clock for FixedClock {
    fn now(&self) -> SystemTime {
        self.0
    }
}

/// A shared clock at a fixed, arbitrary instant in 2023.
pub fn clock() -> Arc<dyn Clock> {
    Arc::new(FixedClock(UNIX_EPOCH + Duration::from_secs(1_700_000_000)))
}

/// The identity private key of a canonical test seed.
pub fn identity_of(seed: &[u8; 64]) -> IdentityPrivateKey {
    Seed::from_provisioning(seed)
        .expect("canonical test seed")
        .identity()
        .expect("identity derivation")
}

/// Lower-case hex of `bytes`.
pub fn hex(bytes: &[u8]) -> String {
    let mut text = String::new();
    for byte in bytes {
        let _ = write!(text, "{byte:02x}");
    }
    text
}

/// Bytes of a hex string; panics on malformed test data.
pub fn from_hex(text: &str) -> Vec<u8> {
    assert_eq!(text.len() % 2, 0, "even number of hex digits");
    text.as_bytes()
        .chunks(2)
        .map(|pair| {
            let digits = std::str::from_utf8(pair).expect("ascii");
            u8::from_str_radix(digits, 16).expect("hex digit")
        })
        .collect()
}
