// SPDX-License-Identifier: AGPL-3.0-only
//! The frozen vectors of the username record (spec 3.6.3 and 3.6.4), read
//! through the public API. `tests/vectors/handle_entry_oracle.py` computes the
//! name, key and cap rows and checks the four frozen records (layout, signed
//! bytes, `AccountId`, index key and both signatures through OpenSSL) without
//! any Pigeon code, so the expected values do not come from the code under test.
//!
//! Format, one `key = value` per line: `cap.*`; `name.NN.typed` (UTF-8 hex)
//! with `name.NN.canonical` or `name.NN.refused`; `key.N.*` for vector account
//! N; `record.N.*` for a record of vector account 1.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::support;

use std::collections::BTreeMap;

use pigeon_crypto::handle::index_key::{HandleIndexKey, HandleSuffix, IndexKind};
use pigeon_crypto::handle::name::{HandleName, ReservedNames};
use pigeon_crypto::identity_records::handle_entry::{
    HandleEntryContext, HandleEntryRules, VerifiedHandleEntry,
};
use pigeon_crypto::mothers::Account;
use pigeon_proto::handle_entry::{
    HandleKind, MAX_HANDLE_ENTRY_ENCODED, MAX_HANDLE_ENTRY_SIGNED_BYTES, SignedHandleEntry,
};
use pigeon_proto::identity_records::NetworkId;
use support::{from_hex, hex};

const VECTORS: &str = crate::vector_files::HANDLE_ENTRY;

/// Exact on purpose: a row added to the file or dropped from it fails here.
const NAME_CASES: usize = 29;
const KEY_ACCOUNTS: usize = 3;
const RECORDS: usize = 4;

fn rows() -> BTreeMap<String, String> {
    VECTORS
        .lines()
        .filter(|line| !line.starts_with('#') && line.contains('='))
        .map(|line| {
            let (key, value) = line.split_once('=').unwrap();
            (key.trim().to_owned(), value.trim().to_owned())
        })
        .collect()
}

/// The ids (`NN` or `N`) of the rows that start with `prefix` and end with `field`.
fn ids(rows: &BTreeMap<String, String>, prefix: &str, field: &str) -> Vec<String> {
    rows.keys()
        .filter_map(|key| key.strip_prefix(prefix)?.strip_suffix(field))
        .map(str::to_owned)
        .collect()
}

#[test]
fn the_cap_rows_are_the_derived_limits() {
    let rows = rows();
    assert_eq!(
        rows["cap.max_encoded"],
        MAX_HANDLE_ENTRY_ENCODED.to_string()
    );
    assert_eq!(
        rows["cap.max_signed_bytes"],
        MAX_HANDLE_ENTRY_SIGNED_BYTES.to_string()
    );
}

#[test]
fn every_typed_name_normalises_or_is_refused_as_the_oracle_says() {
    let rows = rows();
    let cases = ids(&rows, "name.", ".typed");
    assert_eq!(cases.len(), NAME_CASES);
    for case in cases {
        let typed = String::from_utf8(from_hex(&rows[&format!("name.{case}.typed")])).unwrap();
        let result = HandleName::normalize(&typed);
        if let Some(canonical) = rows.get(&format!("name.{case}.canonical")) {
            let name = result.unwrap_or_else(|error| panic!("case {case}: {error:?}"));
            assert_eq!(name.as_str(), canonical, "case {case}");
            assert_eq!(HandleName::from_canonical(canonical.as_bytes()), Ok(name));
        } else {
            let refused = &rows[&format!("name.{case}.refused")];
            assert_eq!(
                format!("{:?}", result.err()),
                format!("Some({refused})"),
                "case {case}"
            );
        }
    }
}

#[test]
fn the_suffix_and_both_index_keys_match_the_oracle() {
    let rows = rows();
    let accounts = ids(&rows, "key.", ".name");
    assert_eq!(accounts.len(), KEY_ACCOUNTS);
    for n in accounts {
        let row = |field: &str| rows[&format!("key.{n}.{field}")].clone();
        let account_id: [u8; 32] = from_hex(&row("account_id")).try_into().unwrap();
        let suffix = HandleSuffix::from_bytes(account_id[..10].try_into().unwrap());
        let name = HandleName::from_canonical(row("name").as_bytes()).unwrap();
        assert_eq!(hex(suffix.as_bytes()), row("suffix"), "account {n}");
        let full = HandleIndexKey::full_handle(&name, &suffix);
        assert_eq!(hex(full.as_bytes()), row("full_handle_key"), "account {n}");
        assert_eq!(
            hex(HandleIndexKey::name(&name).as_bytes()),
            row("name_key"),
            "account {n}"
        );
    }
}

#[test]
fn the_account_of_the_records_is_vector_account_one() {
    let rows = rows();
    let account = Account::of(support::SEED_V1);
    assert_eq!(
        hex(account.keys().account_id().as_bytes()),
        rows["key.1.account_id"]
    );
}

#[test]
fn every_frozen_record_verifies_with_the_fields_and_signed_bytes_of_the_oracle() {
    let rows = rows();
    let records = ids(&rows, "record.", ".bytes");
    assert_eq!(records.len(), RECORDS);
    let rules = HandleEntryRules::new(ReservedNames::new(["root"]).unwrap(), 300);
    for n in records {
        let row = |field: &str| rows[&format!("record.{n}.{field}")].clone();
        let bytes = from_hex(&row("bytes"));
        let network_id = NetworkId::new(from_hex(&row("network_id"))).unwrap();
        let (kind, index) = match row("kind").as_str() {
            "3" => (HandleKind::Entry, IndexKind::FullHandle),
            "4" => (HandleKind::Withdrawal, IndexKind::FullHandle),
            "5" => (HandleKind::Entry, IndexKind::Name),
            "6" => (HandleKind::Withdrawal, IndexKind::Name),
            other => panic!("record {n}: kind {other}"),
        };
        let key_bytes: [u8; 32] = from_hex(&row("index_key")).try_into().unwrap();
        let key = HandleIndexKey::received(index, key_bytes);
        let now: u64 = row("published_at").parse().unwrap();
        let context = HandleEntryContext {
            network_id: &network_id,
            received_under: &key,
            now,
        };
        let entry = VerifiedHandleEntry::verify(&bytes, &rules, &context)
            .unwrap_or_else(|error| panic!("record {n}: {error:?}"));
        assert_eq!(entry.kind(), kind, "record {n}");
        assert_eq!(entry.name().as_str(), row("name"), "record {n}");
        assert_eq!(entry.version().to_string(), row("version"), "record {n}");
        assert_eq!(entry.published_at(), now, "record {n}");
        let decoded = SignedHandleEntry::decode(&bytes).unwrap();
        assert_eq!(
            hex(&decoded.fields.signed_message()),
            row("signed_message"),
            "record {n}"
        );
    }
}
