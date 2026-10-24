// SPDX-License-Identifier: AGPL-3.0-only
//! The frozen vectors of ADR 0021 sections 2.1 and 2.3
//! (`docs/adr/vectors/0021-mailbox-registration-v1.json`, card PS-493), read by
//! the public API of `pigeon-crypto`. The file is made by
//! `internal/adr-vectors/0021/main.rs` (libsignal, seeded) and checked there by
//! `oracle.py`, which uses no libsignal and no `RustCrypto`: the expected
//! answers are not computed by the code under test.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111): a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod support;

use std::collections::BTreeMap;

use pigeon_crypto::error::MailboxRegistrationError;
use pigeon_crypto::mailbox_key::{MailboxPublicKey, mailbox_id_of};
use pigeon_crypto::mailbox_registration::{MailboxRegistration, RegistrationOutcome, VersionFloor};
use pigeon_crypto::mailbox_write_key::MailboxWritePublicKey;
use serde_json::Value;
use support::from_hex;

const VECTORS_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../docs/adr/vectors/0021-mailbox-registration-v1.json"
);

fn vector_file() -> Value {
    let text = std::fs::read_to_string(VECTORS_PATH).expect("the vector file is checked in");
    serde_json::from_str(&text).expect("the vector file is JSON")
}

fn bytes(entry: &Value, name: &str) -> Vec<u8> {
    from_hex(entry[name].as_str().expect("hex field"))
}

fn text<'a>(entry: &'a Value, name: &str) -> &'a str {
    entry[name].as_str().expect("text field")
}

fn version(entry: &Value) -> u64 {
    entry["version"].as_u64().expect("version")
}

fn entries<'a>(file: &'a Value, name: &str) -> &'a Vec<Value> {
    file[name].as_array().expect("array")
}

fn parse(entry: &Value) -> Result<MailboxRegistration, MailboxRegistrationError> {
    MailboxRegistration::from_parts(
        &bytes(entry, "mailbox_public_key"),
        version(entry),
        &bytes(entry, "write_public_key"),
        &bytes(entry, "signature"),
    )
}

/// The name the vector file gives to what the facade answers.
fn name_of(error: MailboxRegistrationError) -> String {
    match error {
        MailboxRegistrationError::MailboxKey(reason) => format!("MailboxKey:{reason:?}"),
        MailboxRegistrationError::WriteKey(reason) => format!("WriteKey:{reason:?}"),
        other => format!("{other:?}"),
    }
}

fn outcome_name(outcome: RegistrationOutcome) -> &'static str {
    match outcome {
        RegistrationOutcome::Newer => "newer",
        RegistrationOutcome::Repeat => "repeat",
    }
}

#[test]
fn the_mailbox_id_of_each_vector_key_is_the_oracle_hash() {
    let file = vector_file();
    for entry in entries(&file, "mailbox_ids") {
        let key = bytes(entry, "mailbox_public_key");
        let expected = bytes(entry, "mailbox_id");
        let id = mailbox_id_of(&key).expect("canonical key");
        assert_eq!(
            id.as_bytes().as_slice(),
            expected.as_slice(),
            "{}",
            text(entry, "id")
        );
        let public = MailboxPublicKey::from_serialized(&key).expect("canonical key");
        assert_eq!(public.mailbox_id(), id);
    }
}

#[test]
fn every_vector_key_is_accepted_or_refused_as_the_oracle_says() {
    let file = vector_file();
    let mut accepted = 0;
    for entry in entries(&file, "keys") {
        let id = text(entry, "id");
        let key = bytes(entry, "bytes");
        let mailbox = MailboxPublicKey::from_serialized(&key);
        let write = MailboxWritePublicKey::from_serialized(&key);
        let hashed = mailbox_id_of(&key);
        if entry["accepted"].as_bool().expect("accepted") {
            accepted += 1;
            assert_eq!(
                mailbox.map(|key| key.serialize().to_vec()),
                Ok(key.clone()),
                "{id}"
            );
            assert_eq!(
                write.map(|key| key.serialize().to_vec()),
                Ok(key.clone()),
                "{id}"
            );
            assert!(hashed.is_ok(), "{id}");
        } else {
            let expected = text(entry, "error");
            for error in [mailbox.err(), write.err(), hashed.err()] {
                let error = error.unwrap_or_else(|| panic!("{id} must be refused"));
                assert_eq!(format!("{error:?}"), expected, "{id}");
            }
        }
    }
    assert!(
        accepted >= 5,
        "the scan keeps accepted keys, or refusal proves nothing"
    );
}

#[test]
fn the_signed_bytes_and_the_content_are_the_oracle_bytes_and_verify_from_nothing() {
    let file = vector_file();
    assert_eq!(file["signed_length"], 96);
    assert_eq!(file["content_length"], 138);
    assert_eq!(
        text(&file["strings"], "registration_domain").as_bytes(),
        b"pigeon.mailbox-keys.v1"
    );
    for entry in entries(&file, "records") {
        let id = text(entry, "id");
        let record = parse(entry).expect("well-formed");
        assert_eq!(
            record.signed_bytes().as_slice(),
            bytes(entry, "signed_bytes"),
            "{id}"
        );
        assert_eq!(
            record.content_bytes().as_slice(),
            bytes(entry, "content"),
            "{id}"
        );
        assert_eq!(
            record.mailbox_id().as_bytes().as_slice(),
            bytes(entry, "mailbox_id"),
            "{id}"
        );
        assert_eq!(record.version(), version(entry), "{id}");
        assert_eq!(
            record.verify(&VersionFloor::Unset),
            Ok(RegistrationOutcome::Newer),
            "{id}"
        );
    }
}

#[test]
fn every_negative_vector_is_refused_with_the_oracle_error() {
    let file = vector_file();
    let negatives = entries(&file, "negatives");
    assert!(
        negatives.len() >= 20,
        "the negative cases keep their number"
    );
    for entry in negatives {
        let id = text(entry, "id");
        let answer = match parse(entry) {
            Err(error) => name_of(error),
            Ok(record) => match record.verify(&VersionFloor::Unset) {
                Err(error) => name_of(error),
                Ok(_) => "accepted".to_owned(),
            },
        };
        assert_eq!(answer, text(&entry["expect"], "error"), "{id}");
    }
}

fn floor_of<'a>(
    held: &Value,
    records: &'a BTreeMap<String, MailboxRegistration>,
) -> VersionFloor<'a> {
    match text(held, "kind") {
        "unset" => VersionFloor::Unset,
        "tombstone" => VersionFloor::Tombstone {
            highest_version: held["highest_version"].as_u64().expect("version"),
        },
        "record" => VersionFloor::Held(&records[text(held, "record")]),
        other => panic!("unknown floor kind {other}"),
    }
}

#[test]
fn every_floor_case_gets_the_oracle_answer() {
    let file = vector_file();
    let records: BTreeMap<String, MailboxRegistration> = entries(&file, "records")
        .iter()
        .map(|entry| {
            (
                text(entry, "id").to_owned(),
                parse(entry).expect("well-formed"),
            )
        })
        .collect();
    let cases = entries(&file, "floors");
    assert!(cases.len() >= 13, "the floor cases keep their number");
    for case in cases {
        let id = text(case, "id");
        let record = &records[text(case, "record")];
        let floor = floor_of(&case["held"], &records);
        let answer = match record.verify(&floor) {
            Ok(outcome) => outcome_name(outcome).to_owned(),
            Err(error) => name_of(error),
        };
        assert_eq!(answer, text(case, "expect"), "{id}");
    }
}
