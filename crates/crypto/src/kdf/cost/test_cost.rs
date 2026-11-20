// SPDX-License-Identifier: AGPL-3.0-only
//! The test-cost Argon2id policy of the ADR 0002 section 2.3 amendment
//! 2026-11-10, with the `m` of the amendment 2026-11-20 (spec section 3.3.3,
//! "Test tuple"): `m` = 16384 KiB (16 MiB), `t` = 1, `p` = 4, with `alg` 1,
//! `version` 0x13 and the same 30-byte layout as a product header.
//!
//! Compiled only with the `test-support` feature (its `mod` line in
//! `kdf/cost.rs`), which no product build enables; `tools/dev/product-artifact-check.sh`
//! lists `test_cost` in `PAC_MARKERS`, so a product artifact that holds this
//! module fails. Selected only by code that a product build does not compile
//! (a `cfg(test)` item, a `tests/` file), through [`policy`]; there is no
//! runtime selector.
//!
//! - Writer: the test tuple on every write, whatever `m` is asked (a new wrap,
//!   a password change, "Reduce memory use", "Strengthen now", a T1 re-wrap);
//!   the `pinned` flag is the wrap's, as in the product.
//! - Reader: the bytes of the exact test tuple (any salt), else the unchanged
//!   product read, so every refusal is the product error for the same bytes.
//! - Raise: never.
//! - Derivation: the test tuple through the hook-free entry of `derivation`,
//!   so a test-cost derivation runs outside the `argon2-heavy` nextest group;
//!   any other header through the product derivation and its group holder.
//!
//! Every rule is a non-generic `#[inline(never)]` function of this module, so
//! its mangled path (`9test_cost`) is in every artifact that holds it.

use std::time::Duration;

use pigeon_platform::memory::MemInfo;

use super::{CostRules, KdfCost, PasswordHeader, derive_in_product_window};
use crate::kdf::derivation::{PwKey, derive_at_test_cost};
use crate::kdf::header::{
    ALG_ARGON2ID_NFKC_V1, ARGON2_VERSION_0X13, HEADER_LEN, KdfHeader, LANES, SALT_LEN,
};
use crate::kdf::{HeaderError, KdfError, RamPolicy, UnlockBudget};
use crate::password::Password;

/// `m` of the test tuple: 16 MiB (spec section 3.3.3, ADR 0002 section 2.3,
/// amendment 2026-11-20). A multiple of `4·p` KiB, so `argon2` uses exactly the
/// memory the header states.
const TEST_MEMORY_KIB: u32 = 16_384;
/// `t` of the test tuple (same amendment).
const TEST_PASSES: u32 = 1;

/// The test-cost policy: the one value of the gated rules below.
///
/// # Invariants
///
/// Only test code calls this: the function exists only with the
/// `test-support` feature, so product code that names it does not build.
#[must_use]
#[inline(never)]
pub fn policy() -> KdfCost {
    KdfCost(&TestCost)
}

/// The rules of the test cost. No derive: it is never compared, shown,
/// defaulted or parsed.
struct TestCost;

impl CostRules for TestCost {
    fn read_header(&self, bytes: &[u8]) -> Result<PasswordHeader, HeaderError> {
        read_header(bytes)
    }

    fn write_header(
        &self,
        _requested_kib: u32,
        salt: [u8; SALT_LEN],
    ) -> Result<PasswordHeader, HeaderError> {
        Ok(write_header(salt))
    }

    fn plan_raise(
        &self,
        _current_kib: u32,
        _last_kdf_time: Duration,
        _memory: Option<MemInfo>,
        _pinned: bool,
        _budget: UnlockBudget,
    ) -> Option<u32> {
        plan_raise()
    }

    fn derive(
        &self,
        password: &Password,
        header: &PasswordHeader,
        memory: Option<MemInfo>,
        policy: RamPolicy,
    ) -> Result<PwKey, KdfError> {
        derive(password, header, memory, policy)
    }
}

/// The exact test tuple with any salt (read as the writer's header for that
/// salt, so it has one encoding), else the unchanged product read.
#[inline(never)]
fn read_header(bytes: &[u8]) -> Result<PasswordHeader, HeaderError> {
    match test_tuple_salt(bytes) {
        Some(salt) => Ok(write_header(salt)),
        None => KdfHeader::decode(bytes).map(PasswordHeader::from_product),
    }
}

/// The salt when `bytes` are exactly 30 bytes of `alg` 1, `version` 0x13,
/// `m` 16384, `t` 1 and `p` 4 (little-endian `u32`), then the salt.
#[inline(never)]
fn test_tuple_salt(bytes: &[u8]) -> Option<[u8; SALT_LEN]> {
    let bytes: &[u8; HEADER_LEN] = bytes.try_into().ok()?;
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
    let is_test_tuple = alg == ALG_ARGON2ID_NFKC_V1
        && version == ARGON2_VERSION_0X13
        && u32::from_le_bytes([m0, m1, m2, m3]) == TEST_MEMORY_KIB
        && u32::from_le_bytes([t0, t1, t2, t3]) == TEST_PASSES
        && u32::from_le_bytes([p0, p1, p2, p3]) == LANES;
    is_test_tuple.then_some(salt)
}

/// The test tuple with `salt`, in the layout of ADR 0002 section 2.3.
#[inline(never)]
fn write_header(salt: [u8; SALT_LEN]) -> PasswordHeader {
    let mut bytes = [0_u8; HEADER_LEN];
    bytes[0] = ALG_ARGON2ID_NFKC_V1;
    bytes[1] = ARGON2_VERSION_0X13;
    bytes[2..6].copy_from_slice(&TEST_MEMORY_KIB.to_le_bytes());
    bytes[6..10].copy_from_slice(&TEST_PASSES.to_le_bytes());
    bytes[10..14].copy_from_slice(&LANES.to_le_bytes());
    bytes[14..].copy_from_slice(&salt);
    PasswordHeader {
        bytes,
        memory_kib: TEST_MEMORY_KIB,
    }
}

/// The raise ladder is off: a test-cost wrap keeps the test tuple.
#[inline(never)]
const fn plan_raise() -> Option<u32> {
    None
}

/// The test tuple through the hook-free derivation; any other header (one
/// the product window accepted) through the product derivation.
#[inline(never)]
fn derive(
    password: &Password,
    header: &PasswordHeader,
    memory: Option<MemInfo>,
    policy: RamPolicy,
) -> Result<PwKey, KdfError> {
    match test_tuple_salt(header.bytes()) {
        Some(salt) => derive_at_test_cost(
            password,
            &salt,
            TEST_MEMORY_KIB,
            TEST_PASSES,
            memory,
            policy,
        ),
        None => derive_in_product_window(password, header, memory, policy),
    }
}

#[cfg(test)]
mod tests {
    //! The test-cost policy (holder SL-HOLD-S02S07 T3, T4, T8 and T12). The
    //! derivations here run Argon2id at the test tuple only, outside the
    //! `argon2-heavy` group.

    use std::marker::PhantomData;

    use proptest::prelude::*;

    use super::*;

    const SALT: [u8; SALT_LEN] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];

    fn raw(alg: u8, version: u8, memory_kib: u32, passes: u32, lanes: u32) -> Vec<u8> {
        let mut bytes = vec![alg, version];
        bytes.extend_from_slice(&memory_kib.to_le_bytes());
        bytes.extend_from_slice(&passes.to_le_bytes());
        bytes.extend_from_slice(&lanes.to_le_bytes());
        bytes.extend_from_slice(&SALT);
        bytes
    }

    /// T3: the exact test tuple and every product window step are read; each
    /// one-field neighbour of the test tuple gets the product error.
    #[test]
    fn the_test_reader_accepts_exactly_the_test_tuple_and_the_product_window() {
        let test_tuple = raw(1, 0x13, 16_384, 1, 4);
        let header = policy()
            .read_header(&test_tuple)
            .expect("the test tuple is read");
        assert_eq!(header.bytes().as_slice(), test_tuple.as_slice());
        assert_eq!(header.memory_kib(), 16_384);
        for memory_kib in (262_144..=1_048_576).step_by(65_536) {
            let product = raw(1, 0x13, memory_kib, 3, 4);
            assert_eq!(
                policy().read_header(&product),
                KdfCost::PRODUCTION.read_header(&product),
                "{memory_kib}"
            );
            assert!(policy().read_header(&product).is_ok(), "{memory_kib}");
        }
        let mut short = test_tuple.clone();
        short.pop();
        let mut long = test_tuple.clone();
        long.push(0);
        for (bytes, expected) in [
            (raw(1, 0x13, 32_768, 1, 4), HeaderError::MemoryBelowFloor),
            (raw(1, 0x13, 16_384, 2, 4), HeaderError::MemoryBelowFloor),
            (raw(1, 0x13, 16_384, 1, 8), HeaderError::MemoryBelowFloor),
            (raw(2, 0x13, 16_384, 1, 4), HeaderError::Alg),
            (raw(1, 0x10, 16_384, 1, 4), HeaderError::Version),
            // The 64 MiB step below the floor is no test tuple either.
            (raw(1, 0x13, 65_536, 1, 4), HeaderError::MemoryBelowFloor),
            (short, HeaderError::Length),
            (long, HeaderError::Length),
        ] {
            assert_eq!(policy().read_header(&bytes), Err(expected), "{bytes:02x?}");
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            failure_persistence: None,
            ..ProptestConfig::default()
        })]

        /// T4: a test-cost header has one encoding, for every salt: the read
        /// keeps the 30 bytes, and the writer gives the same 30 bytes.
        #[test]
        fn a_test_cost_header_has_one_encoding(salt in any::<[u8; SALT_LEN]>()) {
            let mut bytes = raw(1, 0x13, 16_384, 1, 4);
            bytes[14..].copy_from_slice(&salt);
            let read = policy().read_header(&bytes).expect("the test tuple");
            prop_assert_eq!(read.bytes().as_slice(), bytes.as_slice());
            prop_assert_eq!(read, write_header(salt));
            prop_assert_eq!(policy().write_header(262_144, salt), Ok(read));
        }
    }

    /// T5 (header part): whatever `m` a write asks, the test writer gives the
    /// test tuple.
    #[test]
    fn the_test_writer_ignores_the_requested_memory() {
        for requested_kib in [0, 16_384, 65_536, 262_144, 1_048_576, u32::MAX] {
            let header = policy()
                .write_header(requested_kib, SALT)
                .expect("the test writer never refuses");
            assert_eq!(
                header.bytes().as_slice(),
                raw(1, 0x13, 16_384, 1, 4).as_slice()
            );
        }
    }

    /// T6 (plan part): the test cost never plans a raise, even on a machine
    /// with 64 GiB free and a fast derivation.
    #[test]
    fn the_test_plan_never_raises() {
        let plenty = MemInfo {
            available: 64 << 30,
            total: 64 << 30,
        };
        assert_eq!(
            policy().plan_raise(
                16_384,
                Duration::from_millis(1),
                Some(plenty),
                false,
                UnlockBudget::DEFAULT
            ),
            None
        );
        assert!(
            KdfCost::PRODUCTION
                .plan_raise(
                    262_144,
                    Duration::from_millis(1),
                    Some(plenty),
                    false,
                    UnlockBudget::DEFAULT
                )
                .is_some(),
            "control: the product plan raises on the same machine"
        );
    }

    /// T8: the test derivation is Argon2id at `m` = 16384 KiB, `t` = 1,
    /// `p` = 4. The expected values were computed outside this code base with
    /// the Argon2id KDF of OpenSSL 4.1.0 (`openssl kdf -keylen 32
    /// -kdfopt pass:'correct horse battery staple' -kdfopt
    /// hexsalt:000102030405060708090a0b0c0d0e0f -kdfopt iter:<t> -kdfopt
    /// memcost:16384 -kdfopt lanes:4 ARGON2ID`), the same tool that gives
    /// vector A of `kdf::vectors` at 1 MiB and at the floor, and re-derived by
    /// the reference `argon2-cffi` 25.1.0 (`hash_secret_raw`, `Type.ID`,
    /// version 0x13) in the `python:3-slim` container of ADR 0002 section 2.9.
    #[test]
    fn the_test_cost_derivation_is_argon2id_at_the_test_tuple() {
        const AT_T1: &str = "7f6ebd729be1b3c8fbc53b71f0532441a513b155b4b81586c9f9b6db8f0d99a1";
        const AT_T3: &str = "28d9162a39d692c560de0b08d6e4cf0e77022f6c80c67885dc7c7a2db098602d";
        let password = Password::for_unlock("correct horse battery staple").expect("valid");
        let header = write_header(SALT);
        let derived =
            derive(&password, &header, None, RamPolicy::Checked).expect("the test tuple derives");
        assert_eq!(derived.test_bytes(), &unhex(AT_T1));
        assert_ne!(
            derived.test_bytes(),
            &unhex(AT_T3),
            "t = 3 gives another key"
        );
    }

    fn unhex(text: &str) -> [u8; 32] {
        let bytes: Vec<u8> = (0..text.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hex"))
            .collect();
        bytes.try_into().expect("32 bytes")
    }

    /// Whether a type has a trait bound, decided at compile time by the
    /// inherent-beats-trait rule of `key_probes.rs`. Each probe is used once
    /// with a type that has the bound (`String`, the positive control) and
    /// once with the policy types, so both of its methods are used.
    macro_rules! bound_probe {
        ($($bound:tt)+) => {
            use super::PhantomData;

            pub(super) struct Probe<T>(pub(super) PhantomData<T>);

            pub(super) trait Fallback {
                fn holds(&self) -> bool {
                    false
                }
            }

            impl<T> Fallback for Probe<T> {}

            impl<T: $($bound)+> Probe<T> {
                pub(super) fn holds(&self) -> bool {
                    true
                }
            }
        };
    }

    // The probe modules are declared here, not inside the macro: the
    // `source-scope` guard refuses a module declared in a `macro_rules!` body.
    mod default_probe {
        bound_probe!(Default);
    }
    mod debug_probe {
        bound_probe!(std::fmt::Debug);
    }
    mod display_probe {
        bound_probe!(std::fmt::Display);
    }
    mod partial_eq_probe {
        bound_probe!(PartialEq);
    }
    mod serialize_probe {
        bound_probe!(serde::Serialize);
    }
    mod deserialize_probe {
        bound_probe!(serde::de::DeserializeOwned);
    }
    mod from_str_probe {
        bound_probe!(std::str::FromStr);
    }

    /// T12: the policy types have no derived or parsing trait that would give
    /// a default, a printed form, a comparison or a way to select one from data.
    #[test]
    fn the_kdf_cost_has_no_derived_or_parsing_traits() {
        use debug_probe::Fallback as _;
        use default_probe::Fallback as _;
        use deserialize_probe::Fallback as _;
        use display_probe::Fallback as _;
        use from_str_probe::Fallback as _;
        use partial_eq_probe::Fallback as _;
        use serialize_probe::Fallback as _;
        macro_rules! has {
            ($module:ident, $type:ty) => {
                $module::Probe::<$type>(PhantomData).holds()
            };
        }
        let controls = [
            has!(default_probe, String),
            has!(debug_probe, String),
            has!(display_probe, String),
            has!(partial_eq_probe, String),
            has!(serialize_probe, String),
            has!(deserialize_probe, String),
            has!(from_str_probe, String),
        ];
        assert_eq!(controls, [true; 7], "the probes see a bound that holds");
        let cost = [
            has!(default_probe, KdfCost),
            has!(debug_probe, KdfCost),
            has!(display_probe, KdfCost),
            has!(partial_eq_probe, KdfCost),
            has!(serialize_probe, KdfCost),
            has!(deserialize_probe, KdfCost),
            has!(from_str_probe, KdfCost),
        ];
        assert_eq!(cost, [false; 7], "KdfCost");
        let rules = [
            has!(default_probe, TestCost),
            has!(debug_probe, TestCost),
            has!(display_probe, TestCost),
            has!(partial_eq_probe, TestCost),
            has!(serialize_probe, TestCost),
            has!(deserialize_probe, TestCost),
            has!(from_str_probe, TestCost),
        ];
        assert_eq!(rules, [false; 7], "TestCost");
    }
}
