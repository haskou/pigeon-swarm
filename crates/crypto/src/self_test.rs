// SPDX-License-Identifier: AGPL-3.0-only
//! The cryptographic self-test of a starting program (ADR 0001 section 2.15):
//! seven fixed answers, computed through the paths the product uses and compared
//! with published or independently computed values.
//!
//! It finds faults of the processor, the compiler or a library, never
//! tampering. The random generator is not in the table: every program runs
//! [`crate::random::check_generator`] before it. `pigeon-keys` and
//! `pigeon-crypto-primitives` only compute; every expected value and every
//! comparison is here. All inputs are published test data, so nothing here is
//! secret, and no option, feature or variable skips a check.

use std::sync::OnceLock;

use pigeon_crypto_primitives::{password, seed as derive};
use pigeon_keys::{aead, curve, error::KeysError};
use pigeon_platform::SelfTestFailed;
use pigeon_proto::{
    identity_records::IDENTITY_DOC_DOMAIN,
    object_manifest::{BlockSize, OBJECT_HASH_BYTES},
};

use crate::identity_pq::{self, IdentityPqKey, PQ_SIGNATURE_LEN};
use crate::object_blocks::build::ObjectBuilder;
use crate::seed::SEED_LEN;

/// One row of the table: the name of the check and whether its answer is right.
type Check = (&'static str, fn() -> bool);

/// The closed list of ADR 0001 section 2.15, in the order it runs.
const CHECKS: [Check; 7] = [
    ("history object", || history_object(&HISTORY_TAG)),
    ("classical signature", || {
        classical_signature(&XEDDSA_SIGNATURE)
    }),
    ("key agreement", || key_agreement(&AGREEMENT_KEYS)),
    ("post-quantum decapsulation", || {
        decapsulation(pigeon_keys::self_test::decapsulation(), &ML_KEM_SECRET)
    }),
    ("post-quantum signature", || {
        post_quantum_signature(ML_DSA_SIGNATURE)
    }),
    ("password key", || password_key(&ARGON2ID_OUTPUT)),
    ("block tree", || block_tree(&BLOCK_TREE_HASHES)),
];

/// The tag of vector C of ADR 0019 (`docs/adr/vectors/0019-history-v1.json`).
const HISTORY_TAG: [u8; aead::TAG_LEN] = [
    0x49, 0x94, 0xcd, 0xeb, 0xa8, 0xb1, 0x95, 0xad, 0xce, 0x07, 0x4d, 0x81, 0x9a, 0x0c, 0x07, 0x06,
];

/// The signature of libsignal's own test vector (`rust/core/src/curve/curve25519.rs`,
/// `test_signature`, commit `b2a5c30`).
const XEDDSA_SIGNATURE: [u8; curve::SIGNATURE_LEN] = [
    0x5d, 0xe8, 0x8c, 0xa9, 0xa8, 0x9b, 0x4a, 0x11, 0x5d, 0xa7, 0x91, 0x09, 0xc6, 0x7c, 0x9c, 0x74,
    0x64, 0xa3, 0xe4, 0x18, 0x02, 0x74, 0xf1, 0xcb, 0x8c, 0x63, 0xc2, 0x98, 0x4e, 0x28, 0x6d, 0xfb,
    0xed, 0xe8, 0x2d, 0xeb, 0x9d, 0xcd, 0x9f, 0xae, 0x0b, 0xfb, 0xb8, 0x21, 0x56, 0x9b, 0x3d, 0x90,
    0x01, 0xbd, 0x81, 0x30, 0xcd, 0x11, 0xd4, 0x86, 0xce, 0xf0, 0x47, 0xbd, 0x60, 0xb8, 0x6e, 0x88,
];

/// The public key of Alice, after the type byte, and the shared secret (RFC
/// 7748 section 6.1).
const AGREEMENT_KEYS: ([u8; curve::PUBLIC_KEY_LEN], [u8; 32]) = (
    [
        0x05, 0x85, 0x20, 0xf0, 0x09, 0x89, 0x30, 0xa7, 0x54, 0x74, 0x8b, 0x7d, 0xdc, 0xb4, 0x3e,
        0xf7, 0x5a, 0x0d, 0xbf, 0x3a, 0x0d, 0x26, 0x38, 0x1a, 0xf4, 0xeb, 0xa4, 0xa9, 0x8e, 0xaa,
        0x9b, 0x4e, 0x6a,
    ],
    [
        0x4a, 0x5d, 0x9d, 0x5b, 0xa4, 0xce, 0x2d, 0xe1, 0x72, 0x8e, 0x3b, 0xf4, 0x80, 0x35, 0x0f,
        0x25, 0xe0, 0x7e, 0x21, 0xc9, 0x47, 0xd1, 0x9e, 0x33, 0x76, 0xf0, 0x9b, 0x3c, 0x1e, 0x16,
        0x17, 0x42,
    ],
);

/// The shared secret of the NIST ACVP decapsulation case tcId 97.
const ML_KEM_SECRET: [u8; 32] = [
    0x8d, 0x77, 0xe1, 0x68, 0x1d, 0xfb, 0xee, 0x67, 0xff, 0x38, 0x0a, 0xb5, 0xc5, 0xf6, 0x6a, 0x0c,
    0x5a, 0x6d, 0x30, 0xe3, 0x4c, 0xca, 0x71, 0x52, 0x3b, 0x4e, 0xd7, 0xdf, 0xd5, 0x1a, 0x1a, 0x56,
];

/// The signature that OpenSSL made (`tests/vectors/ml_dsa_87/openssl_frozen.txt`,
/// row `sig.pigeon.identity-doc.v2`).
const ML_DSA_SIGNATURE: &[u8; PQ_SIGNATURE_LEN] =
    include_bytes!("self_test/ml_dsa_87_signature.bin");

/// Vector A of ADR 0002 section 2.9.1 at 1 MiB (`argon2-cffi` and OpenSSL).
const ARGON2ID_OUTPUT: [u8; 32] = [
    0x00, 0xa2, 0x56, 0x49, 0xdd, 0xdf, 0xe2, 0x22, 0xcc, 0xc5, 0xe2, 0x74, 0xc6, 0xe0, 0x18, 0x24,
    0x37, 0x67, 0x54, 0x44, 0x9f, 0x71, 0x18, 0x2d, 0x45, 0x08, 0x4a, 0x02, 0x0f, 0x3b, 0x5e, 0x19,
];

/// Over the input with byte `i` equal to `i mod 251`: the official BLAKE3 vector of 102400
/// bytes, the hash of the 64 KiB at byte 65536 as a part of a tree, and the join of it with the
/// hash of the 64 KiB before (`tests/vectors/blake3_official.txt` and
/// `tests/vectors/object_manifest_v1.txt`, the proofs of blocks 0 and 2 of 327697 bytes).
const BLOCK_TREE_HASHES: [[u8; OBJECT_HASH_BYTES]; 3] = [
    [
        0xbc, 0x3e, 0x3d, 0x41, 0xa1, 0x14, 0x6b, 0x06, 0x9a, 0xbf, 0xfa, 0xd3, 0xc0, 0xd4, 0x48,
        0x60, 0xcf, 0x66, 0x43, 0x90, 0xaf, 0xce, 0x4d, 0x96, 0x61, 0xf7, 0x90, 0x2e, 0x79, 0x43,
        0xe0, 0x85,
    ],
    [
        0xb9, 0x5e, 0x6f, 0x9f, 0x78, 0xdc, 0x8d, 0x0f, 0xc3, 0xb4, 0xca, 0xd5, 0x24, 0xc9, 0xd9,
        0x21, 0xe8, 0x46, 0x26, 0xeb, 0x2d, 0x72, 0x70, 0x2d, 0x00, 0x80, 0x93, 0x41, 0xb0, 0xf0,
        0x87, 0x71,
    ],
    [
        0x97, 0x76, 0xca, 0x1d, 0x77, 0x5b, 0xf3, 0x1f, 0xe4, 0x8f, 0x4a, 0x16, 0xb5, 0x96, 0x64,
        0xde, 0xe3, 0xfc, 0x44, 0x93, 0x0d, 0xe3, 0x32, 0xba, 0x40, 0x1d, 0xb7, 0x85, 0x58, 0x0d,
        0x3a, 0x8f,
    ],
];

/// Runs the seven checks at the first call of the process; every later call
/// returns the same verdict.
///
/// # Errors
///
/// [`SelfTestFailed`] when any answer is wrong or could not be computed: the
/// caller handles no key and opens no profile.
pub fn run() -> Result<(), SelfTestFailed> {
    static VERDICT: OnceLock<Result<(), SelfTestFailed>> = OnceLock::new();
    *VERDICT.get_or_init(|| verdict(&CHECKS))
}

/// Passes only when every check of `checks` holds.
fn verdict(checks: &[Check]) -> Result<(), SelfTestFailed> {
    if checks.iter().all(|(_, holds)| holds()) {
        Ok(())
    } else {
        Err(SelfTestFailed)
    }
}

/// HKDF-SHA256 and AES-256-GCM: a full 64 KiB chunk, long enough for the wide
/// code of the cipher, seals to `expected_tag` and opens again, and does not
/// open under a changed tag.
fn history_object(expected_tag: &[u8; aead::TAG_LEN]) -> bool {
    const SEED: &[u8; SEED_LEN] =
        b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";
    const HEADER: [u8; 35] = [
        0x01, 0x01, 0x01, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b,
        0x2c, 0x2d, 0x2e, 0x2f, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a,
        0x3b, 0x3c, 0x3d, 0x3e, 0x3f,
    ];
    const NONCE: [u8; aead::NONCE_LEN] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    const CHUNK_LEN: usize = 65_536;

    let Some(key) = derive::history_root_v1(SEED)
        .and_then(|root| root.object_key(&HEADER))
        .ok()
    else {
        return false;
    };
    let plaintext: Vec<u8> = (0..=250).cycle().take(CHUNK_LEN).collect();
    let mut sealed = plaintext.clone();
    let Ok(tag) = aead::seal_object(&key, &NONCE, &HEADER, &mut sealed) else {
        return false;
    };
    let open = |tag: &[u8; aead::TAG_LEN]| {
        let mut body = sealed.clone();
        aead::open_object(&key, &NONCE, &HEADER, &mut body, tag).map(|()| body)
    };
    (tag, open(&tag), open(&with_one_bit_changed(&tag)))
        == (
            *expected_tag,
            Ok(plaintext),
            Err(KeysError::DecryptionFailed),
        )
}

/// Curve25519 and SHA-512: `signature` verifies, and does not with one bit
/// changed.
fn classical_signature(signature: &[u8; curve::SIGNATURE_LEN]) -> bool {
    const KEY: [u8; curve::PUBLIC_KEY_LEN] = [
        0x05, 0xab, 0x7e, 0x71, 0x7d, 0x4a, 0x16, 0x3b, 0x7d, 0x9a, 0x1d, 0x80, 0x71, 0xdf, 0xe9,
        0xdc, 0xf8, 0xcd, 0xcd, 0x1c, 0xea, 0x33, 0x39, 0xb6, 0x35, 0x6b, 0xe8, 0x4d, 0x88, 0x7e,
        0x32, 0x2c, 0x64,
    ];
    const MESSAGE: [u8; 33] = [
        0x05, 0xed, 0xce, 0x9d, 0x9c, 0x41, 0x5c, 0xa7, 0x8c, 0xb7, 0x25, 0x2e, 0x72, 0xc2, 0xc4,
        0xa5, 0x54, 0xd3, 0xeb, 0x29, 0x48, 0x5a, 0x0e, 0x1d, 0x50, 0x31, 0x18, 0xd1, 0xa8, 0x2d,
        0x99, 0xfb, 0x4a,
    ];
    let Ok(key) = curve::CurvePublicKey::from_serialized(&KEY) else {
        return false;
    };
    accepts_only(signature, |signature| {
        key.verify_xeddsa(&MESSAGE, signature)
    })
}

/// X25519: the public key of a private key, and the shared secret of a pair.
fn key_agreement(expected: &([u8; curve::PUBLIC_KEY_LEN], [u8; 32])) -> bool {
    pigeon_keys::self_test::agreement().as_ref() == Some(expected)
}

/// ML-KEM-1024: the ciphertext gives `expected`, and the changed ciphertext
/// does not (the re-encryption check of FIPS 203).
fn decapsulation(secrets: Option<[[u8; 32]; 2]>, expected: &[u8; 32]) -> bool {
    secrets.map(|secrets| secrets.map(|secret| secret == *expected)) == Some([true, false])
}

/// ML-DSA-87 with its key derived from a seed: `signature` verifies, and does
/// not with one bit changed.
fn post_quantum_signature(signature: &[u8; PQ_SIGNATURE_LEN]) -> bool {
    const SEED: &[u8; SEED_LEN] =
        b"0123456789abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqr";
    const FIELDS: &[u8] = b"frozen record fields v1";
    let Ok(key) = IdentityPqKey::derive_from_seed(SEED).and_then(|key| key.public_key()) else {
        return false;
    };
    accepts_only(signature, |signature| {
        identity_pq::verify(&key, IDENTITY_DOC_DOMAIN, FIELDS, signature)
    })
}

/// Argon2id at 1 MiB, the one cost of the self-test (ADR 0002 section 2.4.1).
fn password_key(expected: &[u8; 32]) -> bool {
    password::known_answer().as_ref() == Some(expected)
}

/// BLAKE3 through the block tree of the data plane: a whole input, one block at its offset and
/// one join give `expected`.
fn block_tree(expected: &[[u8; OBJECT_HASH_BYTES]; 3]) -> bool {
    const OFFICIAL_LEN: usize = 102_400;
    /// Two whole blocks and one of a single byte, so the join of the first two is
    /// not the root.
    const THREE_BLOCKS_LEN: usize = 2 * BLOCK_LEN + 1;
    const BLOCK_LEN: usize = 65_536;

    let input: Vec<u8> = (0..=250).cycle().take(THREE_BLOCKS_LEN).collect();
    let build = |object: &[u8]| {
        let mut builder = ObjectBuilder::new(BlockSize::MIN);
        for block in object.chunks(BLOCK_LEN) {
            builder.push(block).ok()?;
        }
        builder.finish().ok()
    };
    let (Some((whole, _)), Some((_, tree))) = (build(&input[..OFFICIAL_LEN]), build(&input)) else {
        return false;
    };
    let [official, second_block, joined] = expected;
    whole.manifest().tree_root().as_bytes() == official
        && tree
            .proof(0)
            .is_some_and(|proof| proof.starts_with(second_block))
        && tree.proof(2).as_deref() == Some(joined.as_slice())
}

/// Whether `verify` accepts `signature` and refuses it with one bit changed.
fn accepts_only<const LEN: usize>(
    signature: &[u8; LEN],
    verify: impl Fn(&[u8; LEN]) -> bool,
) -> bool {
    [verify(signature), verify(&with_one_bit_changed(signature))] == [true, false]
}

/// A copy of `bytes` with the lowest bit of the first byte changed.
fn with_one_bit_changed<const LEN: usize>(bytes: &[u8; LEN]) -> [u8; LEN] {
    let mut changed = *bytes;
    if let Some(first) = changed.first_mut() {
        *first ^= 1;
    }
    changed
}

#[cfg(test)]
mod tests;
