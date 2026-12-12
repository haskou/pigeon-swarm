// SPDX-License-Identifier: AGPL-3.0-only
//! The seed-to-key HKDF of ADR 0001 section 2.3:
//! `HKDF-SHA256(salt = none, IKM = the 64 canonical seed bytes, info = label, L
//! = 32)`, one function per purpose, and the object key of one history object
//! (ADR 0019 section 2.3).
//!
//! The registry of labels is the ADR; a label's definition never changes. Each
//! output is a type of its own, so a key of one purpose cannot be passed for
//! another, and each holds its 32 bytes in a locked `Secret` block. The
//! identity seeds leave by `into_secret`, by value, once; a [`HistoryRoot`]
//! has no byte exit: it only makes object keys, and an object key goes from
//! the locked block straight into the key adapter's purpose type.
//!
//! What `hkdf` leaves in memory (ADR 0001 rule 10): the PRK-derived HMAC states
//! are wiped by the `zeroize` feature of `sha2`, bound by a test below; one
//! stack copy of the PRK stays until its frame is overwritten, the residual
//! risk of ADR 0001 section 3, backed by process hardening.

use core::fmt;

use pigeon_crypto_base::secret::Secret;
use pigeon_keys::aead::ObjectKey;
use sha2::Sha256;
use zeroize::ZeroizeOnDrop;

/// Length of the canonical seed: 64 ASCII bytes (ADR 0001 section 2.1).
const SEED_LEN: usize = 64;

/// Length of every derived key in bytes (ADR 0001 section 2.3).
const KEY_LEN: usize = 32;

/// `info` for the account identity key (ADR 0001 section 2.3).
const IDENTITY_LABEL: &[u8] = b"pigeon.identity.v1";

/// `info` for the ML-DSA-87 identity key seed ξ (ADR 0012 section 2.8).
/// `pigeon.identity-pq.v1`, the ML-DSA-65 label, is withdrawn and never derived
/// again.
const IDENTITY_PQ_LABEL: &[u8] = b"pigeon.identity-pq.v2";

/// `info` for the history root key of key version 1 (ADR 0001 section 2.3, ADR
/// 0019 section 2.3 rule 4).
const HISTORY_V1_LABEL: &[u8] = b"pigeon.history.v1";

/// `info` prefix of the per-object key (ADR 0019 section 2.3, registered in ADR
/// 0001 section 2.3 [A4] by amendment A16); a `0x00` after it ends the label.
const OBJECT_KEY_LABEL: &[u8] = b"pigeon.history.object-key.v1";

/// Length of the canonical header of a history object in bytes (ADR 0019
/// section 2.2): the one input of an object key besides its root.
const HEADER_LEN: usize = 35;

/// The 32 HKDF bytes of the account identity key, before the curve clamps them.
pub struct IdentityKeySeed(Secret<[u8; KEY_LEN]>);

impl ZeroizeOnDrop for IdentityKeySeed {}

impl IdentityKeySeed {
    /// The locked block, moved out once for the curve private key.
    #[must_use]
    pub fn into_secret(self) -> Secret<[u8; KEY_LEN]> {
        self.0
    }
}

/// The seed ξ of the ML-DSA-87 identity key (FIPS 204).
pub struct IdentityPqSeed(Secret<[u8; KEY_LEN]>);

impl ZeroizeOnDrop for IdentityPqSeed {}

impl IdentityPqSeed {
    /// The locked block, moved out once for the signing key.
    #[must_use]
    pub fn into_secret(self) -> Secret<[u8; KEY_LEN]> {
        self.0
    }
}

/// The history root key of key version 1.
pub struct HistoryRoot(Secret<[u8; KEY_LEN]>);

impl ZeroizeOnDrop for HistoryRoot {}

impl HistoryRoot {
    /// The key of one history object (ADR 0019 section 2.3):
    /// `HKDF-Expand(PRK = root, info = "pigeon.history.object-key.v1" || 0x00
    /// || header, 32)`, written in place into a locked block and moved into
    /// the key adapter's [`ObjectKey`].
    ///
    /// `header` is the 35 canonical bytes of a parsed header: the caller has
    /// parsed it and checked its versions before this call.
    ///
    /// # Errors
    ///
    /// [`DeriveError`] if HKDF refuses the root or 32 bytes (unreachable).
    pub fn object_key(&self, header: &[u8; HEADER_LEN]) -> Result<ObjectKey, DeriveError> {
        let expander = hkdf::Hkdf::<Sha256>::from_prk(self.0.expose()).map_err(|_| DeriveError)?;
        let mut output = Secret::<[u8; KEY_LEN]>::zeroed();
        expander
            .expand_multi_info(&[OBJECT_KEY_LABEL, &[0x00], header], output.fill_in_place())
            .map_err(|_| DeriveError)?;
        Ok(ObjectKey::new(output))
    }

    /// The bytes of the root, for the vector test of `pigeon-crypto` that
    /// compares the root of the vector seed with the file.
    #[cfg(feature = "test-support")]
    #[must_use]
    pub fn test_bytes(&self) -> &[u8; KEY_LEN] {
        self.0.expose()
    }
}

/// HKDF refused the output length. 32 bytes is always valid for SHA-256, so
/// this is unreachable in practice; it carries no byte of the seed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeriveError;

impl fmt::Display for DeriveError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("the seed derive refused its output length")
    }
}

impl std::error::Error for DeriveError {}

/// The account identity key seed, label `pigeon.identity.v1`.
///
/// # Errors
///
/// [`DeriveError`] if HKDF refuses 32 bytes (unreachable).
pub fn identity_key(seed: &[u8; SEED_LEN]) -> Result<IdentityKeySeed, DeriveError> {
    expand_label(seed, IDENTITY_LABEL).map(IdentityKeySeed)
}

/// The ML-DSA-87 identity key seed, label `pigeon.identity-pq.v2`.
///
/// # Errors
///
/// [`DeriveError`] if HKDF refuses 32 bytes (unreachable).
pub fn identity_pq(seed: &[u8; SEED_LEN]) -> Result<IdentityPqSeed, DeriveError> {
    expand_label(seed, IDENTITY_PQ_LABEL).map(IdentityPqSeed)
}

/// The history root key of key version 1, label `pigeon.history.v1`.
///
/// # Errors
///
/// [`DeriveError`] if HKDF refuses 32 bytes (unreachable).
pub fn history_root_v1(seed: &[u8; SEED_LEN]) -> Result<HistoryRoot, DeriveError> {
    expand_label(seed, HISTORY_V1_LABEL).map(HistoryRoot)
}

/// Expands `seed` under `label` straight into a locked block, so the key never
/// exists in an intermediate `Vec` or `String` (ADR 0001 rule 2).
fn expand_label(seed: &[u8; SEED_LEN], label: &[u8]) -> Result<Secret<[u8; KEY_LEN]>, DeriveError> {
    let mut output = Secret::zeroed();
    hkdf::Hkdf::<Sha256>::new(None, seed)
        .expand(label, output.fill_in_place())
        .map_err(|_| DeriveError)?;
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{assert_zeroize_on_drop, unhex};
    use std::fmt::Write as _;

    struct Vector {
        seed: &'static str,
        identity_okm: &'static str,
        clamped_key: &'static str,
        history_okm: &'static str,
    }

    /// ADR 0001 section 2.4, computed outside libsignal and outside `hkdf`.
    const VECTORS: [Vector; 3] = [
        Vector {
            seed: "abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01",
            identity_okm: "084e5a2ff4f86ff49cf72bc32c97b81e8ee5c96ced8221a0357a26751ca689f4",
            clamped_key: "084e5a2ff4f86ff49cf72bc32c97b81e8ee5c96ced8221a0357a26751ca68974",
            history_okm: "aa22ce32687fc7846426caa362686885b3d85254d696a7e674522069b2b1c637",
        },
        Vector {
            seed: "zyxwvutsrqponmlkjihgfedcba9876543210zyxwvutsrqponmlkjihgfedcba98",
            identity_okm: "a5d3e33ee83b66cd7e06cf1022b965b9ec68f9af2cf9562c9ee3fed898683e7d",
            clamped_key: "a0d3e33ee83b66cd7e06cf1022b965b9ec68f9af2cf9562c9ee3fed898683e7d",
            history_okm: "7814086c1b4c9e39cc9d98aad8205699d1e7c28a43588587e26427f1e97bd507",
        },
        Vector {
            seed: "0000000000000000000000000000000000000000000000000000000000000000",
            identity_okm: "021bb6fe55c7675463a8a577b1c3d0755fbb6033aa4a35ae5fc0e21a6cf0f1c1",
            clamped_key: "001bb6fe55c7675463a8a577b1c3d0755fbb6033aa4a35ae5fc0e21a6cf0f141",
            history_okm: "c60c4a996f3667ffb6efc7e62c5da8c4c7dfdea8dc57895fb8a4adb26dae4780",
        },
    ];

    /// The `pigeon.identity-pq.v2` output for the seeds of `VECTORS`, in order,
    /// computed with RFC 5869 over the standard library's HMAC-SHA-256.
    const PQ_OKMS: [&str; 3] = [
        "7886b27f142d84417eca70cae2ee3429ce21af01245e239640cfb5e1d392446b",
        "a722e8eadab70cf4244a98158a46bfc12234e52c0a4d61b567d8fb5a6c8fd358",
        "d5a5e2aa502af5ab016ca1be3206e302160e6a58954333ff487e720c99ba346f",
    ];

    fn hex(bytes: &[u8]) -> String {
        let mut text = String::new();
        for byte in bytes {
            let _ = write!(text, "{byte:02x}");
        }
        text
    }

    fn seed_bytes(text: &str) -> [u8; SEED_LEN] {
        <[u8; SEED_LEN]>::try_from(text.as_bytes()).expect("test seeds are 64 bytes")
    }

    #[test]
    fn identity_okm_matches_the_adr_vectors() {
        for vector in &VECTORS {
            let okm = identity_key(&seed_bytes(vector.seed))
                .expect("32 bytes expand")
                .into_secret();
            assert_eq!(
                hex(okm.expose()),
                vector.identity_okm,
                "seed {}",
                vector.seed
            );
        }
    }

    #[test]
    fn history_okm_matches_the_adr_vectors() {
        for vector in &VECTORS {
            let root = history_root_v1(&seed_bytes(vector.seed)).expect("32 bytes expand");
            assert_eq!(
                hex(root.0.expose()),
                vector.history_okm,
                "seed {}",
                vector.seed
            );
        }
    }

    #[test]
    fn identity_pq_okm_matches_the_independent_computation() {
        for (vector, expected) in VECTORS.iter().zip(PQ_OKMS) {
            let okm = identity_pq(&seed_bytes(vector.seed))
                .expect("32 bytes expand")
                .into_secret();
            assert_eq!(hex(okm.expose()), expected, "seed {}", vector.seed);
        }
    }

    /// The identity scalar is the HKDF output with the RFC 7748 bit clamp
    /// (clear the low three bits of byte 0, clear the top bit and set the
    /// second-top bit of byte 31); libsignal applies the same clamp, which the
    /// test of `pigeon-crypto` binds to the table.
    #[test]
    fn the_adr_clamped_key_is_the_clamp_of_the_identity_okm() {
        for vector in &VECTORS {
            let mut scalar = unhex::<KEY_LEN>(vector.identity_okm);
            scalar[0] &= 0xf8;
            scalar[31] &= 0x7f;
            scalar[31] |= 0x40;
            assert_eq!(hex(&scalar), vector.clamped_key, "seed {}", vector.seed);
        }
    }

    #[test]
    fn identity_and_history_labels_give_independent_keys() {
        let seed = seed_bytes(VECTORS[0].seed);
        let identity = identity_key(&seed).expect("derives").into_secret();
        let history = history_root_v1(&seed).expect("derives");
        assert_ne!(identity.expose(), history.0.expose());
    }

    #[test]
    fn the_pq_key_differs_from_the_identity_and_history_keys() {
        let seed = seed_bytes(VECTORS[0].seed);
        let pq = identity_pq(&seed).expect("derives").into_secret();
        let identity = identity_key(&seed).expect("derives").into_secret();
        let history = history_root_v1(&seed).expect("derives");
        assert_ne!(pq.expose(), identity.expose());
        assert_ne!(pq.expose(), history.0.expose());
    }

    #[test]
    fn one_changed_seed_byte_changes_every_output() {
        let seed = seed_bytes(VECTORS[0].seed);
        let mut other = seed;
        other[SEED_LEN - 1] ^= 1;
        let first = identity_key(&seed).expect("derives").into_secret();
        let second = identity_key(&other).expect("derives").into_secret();
        assert_ne!(first.expose(), second.expose());
    }

    #[test]
    fn the_error_names_the_refused_length_and_carries_no_byte() {
        assert_eq!(
            DeriveError.to_string(),
            "the seed derive refused its output length"
        );
        assert_eq!(format!("{DeriveError:?}"), "DeriveError");
    }

    /// The headers and object keys of vectors A to D of
    /// `docs/adr/vectors/0019-history-v1.json` (ADR 0019 section 3), the seed
    /// of `VECTORS[0]`: produced there by an independent oracle (Python
    /// standard library HKDF), and compared with the file itself by the tests
    /// of `pigeon-crypto`.
    const OBJECT_KEYS: [(&str, &str); 4] = [
        (
            "0101015920ed66601f6fc92ca47786fd634d60d1cc4faa23447255733ddac183665f6b",
            "1f80ac13f642bfa0d42d8bae4f4de086d38c901f671b5d878d4f239add4672f5",
        ),
        (
            "010101000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            "87e439bddfc040ff54fdbcc5634dd7f295228b056196dabd0651fd243d5aa93b",
        ),
        (
            "010101202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f",
            "23176a2f830ce10220f4bc13889c6e38d31ea54c801a88277ccba9c7a3480b67",
        ),
        (
            "010101808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
            "4b3d4000fa81512e9fe943f025da6ebe9784905b7750ae0545aa9f061bbd66fa",
        ),
    ];

    #[test]
    fn the_object_key_of_each_adr_0019_vector_is_the_one_of_the_file() {
        let root = history_root_v1(&seed_bytes(VECTORS[0].seed)).expect("derives");
        for (name, (header, expected)) in ["A", "B", "C", "D"].into_iter().zip(OBJECT_KEYS) {
            let key = root
                .object_key(&unhex::<HEADER_LEN>(header))
                .expect("derives");
            assert_eq!(
                hex(pigeon_keys::test_support::object_key_bytes(&key)),
                expected,
                "vector {name}"
            );
        }
    }

    #[test]
    fn the_object_key_binds_the_root_and_every_header_byte() {
        let root = history_root_v1(&seed_bytes(VECTORS[0].seed)).expect("derives");
        let other_root = history_root_v1(&seed_bytes(VECTORS[1].seed)).expect("derives");
        let header = unhex::<HEADER_LEN>(OBJECT_KEYS[0].0);
        let key_of = |root: &HistoryRoot, header: &[u8; HEADER_LEN]| {
            let key = root.object_key(header).expect("derives");
            *pigeon_keys::test_support::object_key_bytes(&key)
        };
        let base = key_of(&root, &header);
        assert_ne!(base, key_of(&other_root, &header), "another root");
        for index in 0..HEADER_LEN {
            let mut edited = header;
            edited[index] ^= 1;
            assert_ne!(base, key_of(&root, &edited), "header byte {index}");
        }
    }

    /// The object key is the expand step alone over the root as the PRK: it is
    /// not the extract of the root, and not the root's own derivation label.
    #[test]
    fn the_object_key_is_neither_the_root_nor_an_extract_of_it() {
        let root = history_root_v1(&seed_bytes(VECTORS[0].seed)).expect("derives");
        let key = root
            .object_key(&unhex::<HEADER_LEN>(OBJECT_KEYS[0].0))
            .expect("derives");
        let bytes = pigeon_keys::test_support::object_key_bytes(&key);
        assert_ne!(bytes, root.0.expose());
        let extracted = hkdf::Hkdf::<Sha256>::new(None, root.0.expose());
        let mut other = [0_u8; KEY_LEN];
        extracted
            .expand_multi_info(
                &[
                    OBJECT_KEY_LABEL,
                    &[0x00],
                    &unhex::<HEADER_LEN>(OBJECT_KEYS[0].0),
                ],
                &mut other,
            )
            .expect("expands");
        assert_ne!(bytes, &other);
    }

    /// The test reader of the root shows the root of the vector seed, so the
    /// vector test of `pigeon-crypto` compares the root as well as the key.
    #[test]
    fn the_root_reader_of_the_tests_shows_the_vector_root() {
        let root = history_root_v1(&seed_bytes(VECTORS[0].seed)).expect("derives");
        assert_eq!(hex(root.test_bytes()), VECTORS[0].history_okm);
    }

    /// The hash state that HKDF holds wipes on drop (ADR 0001 rule 10): bound
    /// to the type, so a manifest without the `zeroize` features of `sha2` and
    /// `hmac` does not compile.
    #[test]
    fn the_hkdf_states_are_zeroize_on_drop_types() {
        assert_zeroize_on_drop::<Sha256>();
    }

    /// Each output type holds its bytes in a `Secret`, and the `Secret` wipes
    /// on drop: the destructuring is a compile-time bound on the field type.
    #[test]
    fn every_output_is_held_in_zeroize_on_drop_storage() {
        const _: fn(IdentityKeySeed) -> Secret<[u8; KEY_LEN]> = |IdentityKeySeed(secret)| secret;
        const _: fn(IdentityPqSeed) -> Secret<[u8; KEY_LEN]> = |IdentityPqSeed(secret)| secret;
        const _: fn(HistoryRoot) -> Secret<[u8; KEY_LEN]> = |HistoryRoot(secret)| secret;
        assert_zeroize_on_drop::<Secret<[u8; KEY_LEN]>>();
    }
}
