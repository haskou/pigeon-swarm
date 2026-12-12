// SPDX-License-Identifier: AGPL-3.0-only
//! ADR 0008 section 2.11: the independent recomputation of the factor rows of
//! `crates/crypto/tests/vectors/factor_kat.txt` with this crate's own `hkdf`,
//! `hmac` and `sha2` (real primitives, no mocks), outside the derivation of
//! the crate, so the normative vectors cannot drift from their definition. The
//! rest of the file is checked in `pigeon-crypto` (`tests/it/factor_vectors.rs`
//! and `kdf::vectors`).

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup is a test
// failure.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fmt::Write as _;

use hmac::{KeyInit as _, Mac as _};
use sha2::Sha256;

const VECTOR_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../crypto/tests/vectors/factor_kat.txt"
);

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

/// ADR 0002 section 2.6 password-and-factor label and ADR 0008 section 2.9
/// password-only (T2) label.
const UNLOCK_LABEL: &str = "pigeon.unlock.v1";
const PASSWORD_ONLY_UNLOCK_LABEL: &str = "pigeon.unlock.pwonly.v1";

/// The fixed `TPM2_HMAC` message of `linux-tpm` (ADR 0008 section 2.8).
const LINUX_TPM_INPUT: &[u8] = b"pigeon.factor.linux-tpm.input.v1";

/// ADR 0002 section 2.9 vector A `pw_key`s (256 MiB and 1 MiB).
const PW_KEY_A_256_MIB: &str = "446539bd5c5b1ecce56f2120d87c64925395b4bb2016d9369e17e67a0a2cd8db";
const PW_KEY_A_1_MIB: &str = "00a25649dddfe222ccc5e274c6e01824376754449f71182d45084a020f3b5e19";

fn hex(bytes: &[u8]) -> String {
    let mut text = String::new();
    for byte in bytes {
        write!(text, "{byte:02x}").unwrap();
    }
    text
}

fn from_hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
        .collect()
}

/// The value of `key` in the vector file, exactly once.
fn value(key: &str) -> String {
    let text = std::fs::read_to_string(VECTOR_PATH).expect("the vector file is readable");
    let prefix = format!("{key} = ");
    let mut rows = text.lines().filter_map(|line| line.strip_prefix(&prefix));
    let value = rows.next().unwrap_or_else(|| panic!("no row {key}"));
    assert!(rows.next().is_none(), "row {key} twice");
    value.to_owned()
}

/// HKDF-SHA256 with no salt and L = 32, the call shape of ADR 0008 section 2.8
/// and ADR 0002 section 2.6.
fn hkdf_32(input_key_material: &[u8], info: &str) -> String {
    let mut output = [0_u8; 32];
    hkdf::Hkdf::<Sha256>::new(None, input_key_material)
        .expand(info.as_bytes(), &mut output)
        .expect("32 bytes is a valid HKDF-SHA256 length");
    hex(&output)
}

fn hmac_sha256(key: &[u8], message: &[u8]) -> Vec<u8> {
    let mut mac = hmac::Hmac::<Sha256>::new_from_slice(key).expect("any key length");
    mac.update(message);
    mac.finalize().into_bytes().to_vec()
}

#[test]
fn every_factor_is_hkdf_of_the_raw_output_under_its_kind_label() {
    for (kind, label) in FACTOR_LABELS {
        let raw = from_hex(&value(&format!("{kind}.raw")));
        assert_eq!(
            hkdf_32(&raw, label),
            value(&format!("{kind}.factor")),
            "{kind}"
        );
    }
}

#[test]
fn linux_tpm_raw_output_is_the_hmac_of_the_fixed_per_kind_input() {
    let input = from_hex(&value("linux-tpm.input"));
    assert_eq!(input, LINUX_TPM_INPUT);
    let key = from_hex(&value("linux-tpm.hmac_key"));
    assert_eq!(hex(&hmac_sha256(&key, &input)), value("linux-tpm.raw"));
}

#[test]
fn factor_labels_separate_the_kinds_over_the_same_raw_output() {
    let common: Vec<u8> = (0x20..0x40).collect();
    let mut factors = Vec::new();
    for (kind, label) in FACTOR_LABELS {
        let factor = value(&format!("common.{kind}.factor"));
        assert_eq!(hkdf_32(&common, label), factor, "{kind}");
        factors.push(factor);
    }
    factors.sort_unstable();
    factors.dedup();
    assert_eq!(factors.len(), FACTOR_LABELS.len());
}

#[test]
fn password_only_wrap_key_has_its_own_label_and_is_not_unlock_v1_with_a_zero_factor() {
    for (key, pw_key) in [
        ("pwonly.A_256MiB.wrap_key", PW_KEY_A_256_MIB),
        ("pwonly.A_1MiB.wrap_key", PW_KEY_A_1_MIB),
    ] {
        let pw_key = from_hex(pw_key);
        let wrap_key = value(key);
        assert_eq!(hkdf_32(&pw_key, PASSWORD_ONLY_UNLOCK_LABEL), wrap_key);
        let mut zero_factor_input = pw_key.clone();
        zero_factor_input.extend_from_slice(&[0_u8; 32]);
        assert_ne!(hkdf_32(&zero_factor_input, UNLOCK_LABEL), wrap_key);
    }
}

#[test]
fn factor_feeds_the_adr_0002_unlock_label_after_the_password_key() {
    let mut input_key_material = from_hex(PW_KEY_A_1_MIB);
    input_key_material.extend_from_slice(&from_hex(&value("macos-se.factor")));
    assert_eq!(
        hkdf_32(&input_key_material, UNLOCK_LABEL),
        value("chain.A_1MiB.macos-se.unlock_v1.wrap_key")
    );
}
