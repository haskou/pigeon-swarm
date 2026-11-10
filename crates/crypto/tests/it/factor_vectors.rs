// SPDX-License-Identifier: AGPL-3.0-only
//! ADR 0008 section 2.11: the keystore factor known-answer file
//! `tests/vectors/factor_kat.txt`, checked with this crate's own `hkdf`,
//! `hmac` and `sha2` (real primitives, no mocks), so the normative vectors
//! cannot drift from their definition or from the ADR text.
//!
//! The RFC 9380 `hash_to_curve` peer points are checked here with the crate's
//! own `p256` (card PS-210), after the five RFC 9380 Appendix J.1.1 vectors of
//! the suite. The ECDH rows and `derive_factor` itself are checked by the unit
//! tests of the factor module (`src/factor/tests.rs`), which drive the real
//! module with a software key of the device scalar; the two independent
//! oracles of `tests/vectors/reproduce.sh` (`RustCrypto` `p256` and
//! `@noble/curves`) reproduce every row as well (ADR 0008 section 2.11).

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111): a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::support;

use std::collections::BTreeMap;

use hmac::{KeyInit as _, Mac as _};
use p256::NistP256;
use p256::elliptic_curve::sec1::ToSec1Point as _;
use p256::hash2curve::GroupDigest as _;
use sha2::{Digest, Sha256};
use support::{from_hex, hex};

const VECTOR_FILE: &str = include_str!("../vectors/factor_kat.txt");
/// RFC 9380 Appendix J.1.1, suite `P256_XMD:SHA-256_SSWU_RO_`: hex message,
/// `P.x`, `P.y`, tab-separated.
const RFC9380_J11_FILE: &str = include_str!("../vectors/rfc9380_j11_p256_ro.tsv");
/// The DST of the RFC 9380 Appendix J.1.1 vectors.
const RFC9380_J11_DST: &[u8] = b"QUUX-V01-CS02-with-P256_XMD:SHA-256_SSWU_RO_";
/// ADR 0008, relative to this crate; read at run time (a compile-time include
/// would pull a file from outside the crate into its sources, which the
/// `source-scope` guard forbids).
const ADR_0008_PATH: &str = "../../docs/adr/0008-keystore-second-factor.md";

/// The factor kinds of ADR 0008 section 2.8 that have a hardware or stored
/// raw output, with their HKDF label, in the order of the kind table. Each
/// label is written out (not formatted) so the registry scan of ADR 0001
/// [A4] sees it.
const FACTOR_LABELS: [(&str, &str); 5] = [
    ("macos-se", "pigeon.factor.macos-se.v1"),
    ("windows-tpm", "pigeon.factor.windows-tpm.v1"),
    ("windows-tpm-rsa", "pigeon.factor.windows-tpm-rsa.v1"),
    ("linux-tpm", "pigeon.factor.linux-tpm.v1"),
    ("os-keychain", "pigeon.factor.os-keychain.v1"),
];

/// RFC 9380 `hash_to_curve` DST of each ECDH kind (ADR 0008 section 2.8).
const PEER_POINT_DSTS: [(&str, &str); 2] = [
    ("macos-se", "pigeon.factor.macos-se.peer.v1"),
    ("windows-tpm", "pigeon.factor.windows-tpm.peer.v1"),
];

/// The fixed per-kind hardware inputs (ADR 0008 section 2.8): the `TPM2_HMAC`
/// message and the message whose SHA-256 the RSA fallback signs.
const LINUX_TPM_INPUT: &[u8] = b"pigeon.factor.linux-tpm.input.v1";
const WINDOWS_TPM_RSA_INPUT: &[u8] = b"pigeon.factor.windows-tpm-rsa.input.v1";

/// ADR 0002 section 2.6 password-and-factor label and ADR 0008 section 2.9
/// password-only (T2) label.
const UNLOCK_LABEL: &str = "pigeon.unlock.v1";
const PASSWORD_ONLY_UNLOCK_LABEL: &str = "pigeon.unlock.pwonly.v1";

/// Raw output length per kind (ADR 0008 section 2.8): the P-256 ECDH
/// x-coordinate, the RSA-2048 signature, the `TPM2_HMAC` (HMAC-SHA256) output
/// and the stored T1 value.
const RAW_LENGTHS: [(&str, usize); 5] = [
    ("macos-se", 32),
    ("windows-tpm", 32),
    ("windows-tpm-rsa", 256),
    ("linux-tpm", 32),
    ("os-keychain", 32),
];

/// ADR 0002 section 2.9 vector A `pw_key`s (256 MiB and 1 MiB).
const PW_KEY_A_256_MIB: &str = "446539bd5c5b1ecce56f2120d87c64925395b4bb2016d9369e17e67a0a2cd8db";
const PW_KEY_A_1_MIB: &str = "00a25649dddfe222ccc5e274c6e01824376754449f71182d45084a020f3b5e19";

/// Every key of the file, exactly once (28 rows).
const EXPECTED_KEYS: [&str; 28] = [
    "device_scalar",
    "device_pub",
    "macos-se.peer_dst",
    "macos-se.peer_pub",
    "macos-se.raw",
    "macos-se.factor",
    "windows-tpm.peer_dst",
    "windows-tpm.peer_pub",
    "windows-tpm.raw",
    "windows-tpm.factor",
    "linux-tpm.hmac_key",
    "linux-tpm.input",
    "linux-tpm.raw",
    "linux-tpm.factor",
    "windows-tpm-rsa.input",
    "windows-tpm-rsa.digest",
    "windows-tpm-rsa.raw",
    "windows-tpm-rsa.factor",
    "os-keychain.raw",
    "os-keychain.factor",
    "common.macos-se.factor",
    "common.windows-tpm.factor",
    "common.windows-tpm-rsa.factor",
    "common.linux-tpm.factor",
    "common.os-keychain.factor",
    "pwonly.A_256MiB.wrap_key",
    "pwonly.A_1MiB.wrap_key",
    "chain.A_1MiB.macos-se.unlock_v1.wrap_key",
];

/// Parses `key = value` lines; `#` lines are comments. Refuses blank or
/// malformed lines, duplicate keys and any key set other than `expected`.
fn parse_vectors(text: &str, expected: &[&str]) -> Result<BTreeMap<String, String>, String> {
    let mut vectors = BTreeMap::new();
    for (index, line) in text.lines().enumerate() {
        if line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once(" = ") else {
            return Err(format!("line {}: not `key = value`", index + 1));
        };
        if key.is_empty() || value.is_empty() || value.contains(" = ") {
            return Err(format!("line {}: malformed", index + 1));
        }
        if vectors.insert(key.to_owned(), value.to_owned()).is_some() {
            return Err(format!("duplicate key {key}"));
        }
    }
    for key in vectors.keys() {
        if !expected.contains(&key.as_str()) {
            return Err(format!("unknown key {key}"));
        }
    }
    for key in expected {
        if !vectors.contains_key(*key) {
            return Err(format!("missing key {key}"));
        }
    }
    Ok(vectors)
}

fn vectors() -> BTreeMap<String, String> {
    parse_vectors(VECTOR_FILE, &EXPECTED_KEYS).expect("factor_kat.txt is well formed")
}

fn value<'a>(vectors: &'a BTreeMap<String, String>, key: &str) -> &'a str {
    vectors.get(key).map(String::as_str).expect("key present")
}

/// HKDF-SHA256 with no salt and L = 32, the call shape of ADR 0008 section 2.8
/// and ADR 0002 section 2.6.
#[expect(
    clippy::disallowed_types,
    reason = "test: the independent HKDF of a vector, outside the crate's derivation"
)]
fn hkdf_32(input_key_material: &[u8], info: &str) -> String {
    let mut output = [0_u8; 32];
    hkdf::Hkdf::<Sha256>::new(None, input_key_material)
        .expand(info.as_bytes(), &mut output)
        .expect("32 bytes is a valid HKDF-SHA256 length");
    hex(&output)
}

#[test]
fn vector_file_has_exactly_the_documented_keys() {
    assert_eq!(vectors().len(), EXPECTED_KEYS.len());
}

#[test]
fn vector_parser_refuses_duplicate_unknown_missing_and_malformed_lines() {
    let expected = ["a", "b"];
    assert!(parse_vectors("a = 01\nb = 02\n", &expected).is_ok());
    let refused = [
        ("a = 01\na = 01\nb = 02\n", "duplicate key a"),
        ("a = 01\nb = 02\nc = 03\n", "unknown key c"),
        ("a = 01\n", "missing key b"),
        ("a = 01\n\nb = 02\n", "line 2: not `key = value`"),
        ("a=01\nb = 02\n", "line 1: not `key = value`"),
        ("a = 01 = 02\nb = 02\n", "line 1: malformed"),
        ("", "missing key a"),
    ];
    for (text, error) in refused {
        assert_eq!(
            parse_vectors(text, &expected),
            Err(error.to_owned()),
            "{text:?}"
        );
    }
}

#[test]
fn every_factor_is_hkdf_of_the_raw_output_under_its_kind_label() {
    let vectors = vectors();
    for (kind, label) in FACTOR_LABELS {
        let raw = from_hex(value(&vectors, &format!("{kind}.raw")));
        assert_eq!(
            hkdf_32(&raw, label),
            value(&vectors, &format!("{kind}.factor")),
            "{kind}"
        );
    }
}

#[test]
fn raw_outputs_have_the_length_of_their_kind_and_are_never_all_zero() {
    let vectors = vectors();
    for (kind, length) in RAW_LENGTHS {
        let raw = from_hex(value(&vectors, &format!("{kind}.raw")));
        assert_eq!(raw.len(), length, "{kind}");
        assert!(
            raw.iter().any(|byte| *byte != 0),
            "{kind} raw output is all zero"
        );
    }
}

#[expect(
    clippy::disallowed_types,
    reason = "test: recomputes the normative raw output with a real HMAC-SHA256"
)]
fn hmac_sha256(key: &[u8], message: &[u8]) -> Vec<u8> {
    let mut mac = hmac::Hmac::<Sha256>::new_from_slice(key).expect("any key length");
    mac.update(message);
    mac.finalize().into_bytes().to_vec()
}

#[test]
fn linux_tpm_raw_output_is_the_hmac_of_the_fixed_per_kind_input() {
    let vectors = vectors();
    let input = from_hex(value(&vectors, "linux-tpm.input"));
    assert_eq!(input, LINUX_TPM_INPUT);
    let key = from_hex(value(&vectors, "linux-tpm.hmac_key"));
    assert_eq!(
        hex(&hmac_sha256(&key, &input)),
        value(&vectors, "linux-tpm.raw")
    );
}

#[test]
fn windows_rsa_fallback_signs_the_sha256_of_the_fixed_per_kind_input() {
    let vectors = vectors();
    let input = from_hex(value(&vectors, "windows-tpm-rsa.input"));
    assert_eq!(input, WINDOWS_TPM_RSA_INPUT);
    assert_eq!(
        hex(&Sha256::digest(&input)),
        value(&vectors, "windows-tpm-rsa.digest")
    );
}

#[test]
fn peer_points_are_uncompressed_sec1_and_their_dst_names_the_kind() {
    let vectors = vectors();
    for (kind, dst) in PEER_POINT_DSTS {
        assert_eq!(value(&vectors, &format!("{kind}.peer_dst")), dst);
        let point = from_hex(value(&vectors, &format!("{kind}.peer_pub")));
        assert_eq!(point.len(), 65, "{kind}");
        assert_eq!(point[0], 0x04, "{kind}");
    }
}

#[test]
fn factor_labels_separate_the_kinds_over_the_same_raw_output() {
    let vectors = vectors();
    let common: Vec<u8> = (0x20..0x40).collect();
    let mut factors = Vec::new();
    for (kind, label) in FACTOR_LABELS {
        let factor = value(&vectors, &format!("common.{kind}.factor"));
        assert_eq!(hkdf_32(&common, label), factor, "{kind}");
        factors.push(factor);
    }
    factors.sort_unstable();
    factors.dedup();
    assert_eq!(factors.len(), FACTOR_LABELS.len());
}

#[test]
fn password_only_wrap_key_has_its_own_label_and_is_not_unlock_v1_with_a_zero_factor() {
    let vectors = vectors();
    for (key, pw_key) in [
        ("pwonly.A_256MiB.wrap_key", PW_KEY_A_256_MIB),
        ("pwonly.A_1MiB.wrap_key", PW_KEY_A_1_MIB),
    ] {
        let pw_key = from_hex(pw_key);
        let wrap_key = value(&vectors, key);
        assert_eq!(hkdf_32(&pw_key, PASSWORD_ONLY_UNLOCK_LABEL), wrap_key);
        let mut zero_factor_input = pw_key.clone();
        zero_factor_input.extend_from_slice(&[0_u8; 32]);
        assert_ne!(hkdf_32(&zero_factor_input, UNLOCK_LABEL), wrap_key);
    }
}

#[test]
fn factor_feeds_the_adr_0002_unlock_label_after_the_password_key() {
    let vectors = vectors();
    let mut input_key_material = from_hex(PW_KEY_A_1_MIB);
    input_key_material.extend_from_slice(&from_hex(value(&vectors, "macos-se.factor")));
    assert_eq!(
        hkdf_32(&input_key_material, UNLOCK_LABEL),
        value(&vectors, "chain.A_1MiB.macos-se.unlock_v1.wrap_key")
    );
}

/// The ADR prints every vector line verbatim, except the 256-byte RSA stand-in
/// raw output, which it describes as `00 01 .. ff`.
#[test]
fn adr_0008_prints_the_same_vectors_as_the_file() {
    let adr = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(ADR_0008_PATH),
    )
    .expect("ADR 0008 is readable");
    let vectors = vectors();
    for (key, value) in &vectors {
        if key == "windows-tpm-rsa.raw" {
            let counting: Vec<u8> = (0..=255).collect();
            assert_eq!(*value, hex(&counting));
            continue;
        }
        let line = format!("{key} = {value}");
        assert!(
            adr.lines().any(|text| text.trim() == line),
            "ADR 0008 lacks `{line}`"
        );
    }
}

/// RFC 9380 `hash_to_curve` with the suite `P256_XMD:SHA-256_SSWU_RO_`, SEC1
/// uncompressed, from the crate's own `p256` (ADR 0008 section 2.6).
fn hash_to_curve(dst: &[u8], message: &[u8]) -> String {
    let point = NistP256::hash_from_bytes(&[message], &[dst]).expect("hash_to_curve");
    hex(point.to_affine().to_sec1_point(false).as_bytes())
}

/// The suite is checked against the standard before any Pigeon point: all
/// five RFC 9380 Appendix J.1.1 vectors.
#[test]
fn the_crates_p256_reproduces_the_rfc_9380_j11_vectors() {
    let mut matched = 0;
    for line in RFC9380_J11_FILE
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
    {
        let fields: Vec<&str> = line.split('\t').collect();
        assert_eq!(fields.len(), 3, "{line}");
        let message = from_hex(fields[0]);
        assert_eq!(
            hash_to_curve(RFC9380_J11_DST, &message),
            format!("04{}{}", fields[1], fields[2]),
            "message {}",
            fields[0]
        );
        matched += 1;
    }
    assert_eq!(matched, 5);
}

/// ADR 0008 section 2.8 rule 3 and 2.11: each peer point is
/// `hash_to_curve(msg = empty, DST = pigeon.factor.<kind>.peer.v1)`.
#[test]
fn peer_points_are_hash_to_curve_of_the_empty_message_under_their_dst() {
    let vectors = vectors();
    for (kind, dst) in PEER_POINT_DSTS {
        assert_eq!(
            hash_to_curve(dst.as_bytes(), b""),
            value(&vectors, &format!("{kind}.peer_pub")),
            "{kind}"
        );
    }
}
