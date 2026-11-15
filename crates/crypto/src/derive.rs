// SPDX-License-Identifier: AGPL-3.0-only
//! The seed-to-key HKDF of ADR 0001 section 2.3 (crate-private).
//!
//! ```text
//! IKM  = the 64 canonical ASCII bytes of the seed
//! salt = none  (RFC 5869: HashLen zero bytes)
//! info = label (ASCII, no NUL, no length prefix)
//! L    = 32    OKM = HKDF-Expand(HKDF-Extract(salt, IKM), info, 32), SHA-256
//! ```
//!
//! The registry of labels is the ADR; a label's definition never changes.
//! Nothing here is public: the output only ever lands in a secret type.
//!
//! # What `hkdf` leaves in memory (ADR 0001 rule 10, read from the sources)
//!
//! Read in `hkdf` 0.13.0, `hmac` 0.13.0, `digest` 0.11.3 and `sha2` 0.11.1:
//! `Hkdf` holds one `Hmac<Sha256>` and has no `Drop` of its own; `HmacCore`
//! holds two `Sha256VarCore` states (inner and outer pad, derived from the PRK)
//! and has no `Drop` either, but `Sha256VarCore` does: with the `zeroize`
//! feature of `sha2` (enabled in the workspace `Cargo.toml`, and for `hmac`)
//! its `Drop` wipes the state, so the PRK-derived HMAC states are wiped when
//! the `Hkdf` goes out of scope. Not wiped, and not fixable from outside: in
//! `Hkdf::new` the 32-byte PRK `Output` is discarded as a plain array, and in
//! `expand` the last output block (`prev`) is a plain `Output` on the stack,
//! so one stack copy of the PRK and of the key itself stay until the frames are
//! overwritten. This is the residual risk of ADR 0001 section 3 (stack copies);
//! the backstop is process hardening, not this module.

use sha2::Sha256;

use crate::error::CryptoError;
use crate::seed::SEED_LEN;

/// `info` for the account identity key (ADR 0001 section 2.3).
pub(crate) const IDENTITY_LABEL: &[u8] = b"pigeon.identity.v1";

/// `info` for the ML-DSA-87 identity key seed ξ (spec section 3.13.2, ADR 0012
/// section 2.8). `pigeon.identity-pq.v1`, the ML-DSA-65 label, is withdrawn and
/// never derived again (spec section 3.13.10).
pub(crate) const IDENTITY_PQ_LABEL: &[u8] = b"pigeon.identity-pq.v2";

/// `info` for the history root key (ADR 0001 section 2.3, ADR 0019 section 2.3
/// rule 4): the one definition of this label, used by the history key version 1
/// and by the vectors of this module.
pub(crate) const HISTORY_LABEL: &[u8] = b"pigeon.history.v1";

/// Length of every derived key in bytes (ADR 0001 section 2.3).
pub(crate) const DERIVED_KEY_LEN: usize = 32;

/// Expands `seed` under `label` straight into `output`.
///
/// `output` is the caller's secret block, so the key is written in place and
/// never exists in an intermediate `Vec` or `String` (ADR 0001 rule 2).
///
/// # Errors
///
/// [`CryptoError::Internal`] if HKDF refuses the length; 32 bytes is always
/// valid for SHA-256, so this is unreachable in practice but never panics.
#[expect(
    clippy::disallowed_types,
    reason = "PS-863: the labels of the seed derive through this function alone"
)]
pub(crate) fn expand_label(
    seed: &[u8; SEED_LEN],
    label: &[u8],
    output: &mut [u8; DERIVED_KEY_LEN],
) -> Result<(), CryptoError> {
    hkdf::Hkdf::<Sha256>::new(None, seed)
        .expand(label, output)
        .map_err(|_| CryptoError::Internal)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fmt::Write as _;
    use zeroize::Zeroizing;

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

    fn expand(seed: &str, label: &[u8]) -> Zeroizing<[u8; DERIVED_KEY_LEN]> {
        let mut output = Zeroizing::new([0_u8; DERIVED_KEY_LEN]);
        expand_label(&seed_bytes(seed), label, &mut output).expect("32 bytes expand");
        output
    }

    #[test]
    fn identity_okm_matches_the_adr_vectors() {
        for vector in &VECTORS {
            let okm = expand(vector.seed, IDENTITY_LABEL);
            assert_eq!(hex(&*okm), vector.identity_okm, "seed {}", vector.seed);
        }
    }

    #[test]
    fn history_okm_matches_the_adr_vectors() {
        for vector in &VECTORS {
            let okm = expand(vector.seed, HISTORY_LABEL);
            assert_eq!(hex(&*okm), vector.history_okm, "seed {}", vector.seed);
        }
    }

    /// libsignal clamps the scalar; the vectors record what it ends up with.
    /// Tests may call `serialize` on private material (ADR 0001 rule 5).
    #[test]
    fn libsignal_clamps_the_okm_to_the_adr_clamped_key() {
        for vector in &VECTORS {
            let okm = expand(vector.seed, IDENTITY_LABEL);
            let clamped = crate::keys::test_support::clamped_scalar(&*okm);
            assert_eq!(hex(&clamped), vector.clamped_key);
        }
    }

    #[test]
    fn identity_and_history_labels_give_independent_keys() {
        let vector = &VECTORS[0];
        assert_ne!(
            expand(vector.seed, IDENTITY_LABEL).as_slice(),
            expand(vector.seed, HISTORY_LABEL).as_slice()
        );
    }
}
