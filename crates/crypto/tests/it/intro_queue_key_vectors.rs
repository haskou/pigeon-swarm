// SPDX-License-Identifier: AGPL-3.0-only
//! The frozen vector of the intro queue key (ADR 0021 section 2.7, card PS-555),
//! `docs/adr/vectors/0021-intro-queue-key-v1.json`, read through the public API of
//! `pigeon-crypto`. The file is made by `internal/adr-vectors/0021/queue_main.rs` (`sha2`
//! only) and checked there by `queue_oracle.py`, which uses `hashlib` alone: the expected
//! keys are not computed by the code under test.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111): a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::support;

use pigeon_crypto::intro_queue_key::intro_queue_key;
use serde_json::Value;
use support::from_hex;

const VECTORS_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../docs/adr/vectors/0021-intro-queue-key-v1.json"
);

/// Exact on purpose: a case added to the file or dropped from it fails here.
const CASE_COUNT: usize = 10;
/// Per case: five single-bit flips, one device change and one domain change.
const TAMPERS_PER_CASE: usize = 7;

fn vector_file() -> Value {
    let text = std::fs::read_to_string(VECTORS_PATH).expect("the vector file is checked in");
    serde_json::from_str(&text).expect("the vector file is JSON")
}

fn array<const N: usize>(entry: &Value, name: &str) -> [u8; N] {
    from_hex(entry[name].as_str().expect("hex field"))
        .try_into()
        .expect("fixed length")
}

fn device_id(entry: &Value) -> u8 {
    u8::try_from(entry["device_id"].as_u64().expect("device id")).expect("one byte")
}

fn case<'a>(file: &'a Value, id: &str) -> &'a Value {
    file["cases"]
        .as_array()
        .expect("cases")
        .iter()
        .find(|entry| entry["id"] == id)
        .expect("base case exists")
}

#[test]
fn every_case_has_the_oracle_key() {
    let file = vector_file();
    let cases = file["cases"].as_array().expect("cases");
    assert_eq!(cases.len(), CASE_COUNT);
    for entry in cases {
        let account: [u8; 32] = array(entry, "account_id");
        let expected: [u8; 32] = array(entry, "intro_queue_key");
        let key = intro_queue_key(&account, device_id(entry));
        assert_eq!(key.as_bytes(), &expected, "{}", entry["id"]);
    }
}

#[test]
fn the_oracle_hash_input_is_the_prefix_the_account_and_one_device_byte() {
    let file = vector_file();
    assert_eq!(
        file["strings"]["intro_queue_key_prefix"].as_str(),
        Some("pigeon.intro-queue-key.v1")
    );
    for entry in file["cases"].as_array().expect("cases") {
        let mut expected = b"pigeon.intro-queue-key.v1".to_vec();
        expected.extend_from_slice(&array::<32>(entry, "account_id"));
        expected.push(device_id(entry));
        let stored = from_hex(entry["hash_input"].as_str().expect("hash input"));
        assert_eq!(stored, expected, "{}", entry["id"]);
        assert_eq!(stored.len(), 58);
    }
}

#[test]
fn tampered_account_and_device_inputs_have_their_own_oracle_keys_and_differ_from_the_base() {
    let file = vector_file();
    let tampers = file["tampers"].as_array().expect("tampers");
    assert_eq!(tampers.len(), CASE_COUNT * TAMPERS_PER_CASE);
    let mut checked = 0;
    for tamper in tampers {
        let kind = tamper["kind"].as_str().expect("kind");
        if kind == "domain_change" {
            continue;
        }
        let base = case(&file, tamper["base"].as_str().expect("base"));
        let key = intro_queue_key(&array(tamper, "account_id"), device_id(tamper));
        let expected: [u8; 32] = array(tamper, "intro_queue_key");
        assert_eq!(key.as_bytes(), &expected, "{}", tamper["id"]);
        let base_key = intro_queue_key(&array(base, "account_id"), device_id(base));
        assert_ne!(key, base_key, "{}", tamper["id"]);
        checked += 1;
    }
    assert_eq!(checked, CASE_COUNT * (TAMPERS_PER_CASE - 1));
}

#[test]
fn a_key_under_another_domain_is_never_the_function_output() {
    let file = vector_file();
    // Derived from the vector file, not written as a `pigeon.` literal: the
    // registry scan in `pigeon-proto` (`signing_domains`) rejects any
    // unregistered `pigeon.` string in the workspace, and this negative domain
    // must not be registered. It is pinned to the v1 prefix with the version
    // bumped, so the test still fails if the vector file names another string.
    let strings = &file["strings"];
    let prefix = strings["intro_queue_key_prefix"].as_str().expect("prefix");
    let other_domain = strings["other_domain"].as_str().expect("other domain");
    assert_eq!(other_domain, prefix.replace(".v1", ".v2"));
    let mut checked = 0;
    for tamper in file["tampers"].as_array().expect("tampers") {
        if tamper["kind"] != "domain_change" {
            continue;
        }
        assert_eq!(tamper["prefix"].as_str(), Some(other_domain));
        let foreign: [u8; 32] = array(tamper, "intro_queue_key");
        let key = intro_queue_key(&array(tamper, "account_id"), device_id(tamper));
        assert_ne!(key.as_bytes(), &foreign, "{}", tamper["id"]);
        checked += 1;
    }
    assert_eq!(checked, CASE_COUNT);
}
