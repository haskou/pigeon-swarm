// SPDX-License-Identifier: AGPL-3.0-only
//! The seen-base-key names are reserved (ADR 0014 section 2.6.2, ADR 0028 section 2.1 rule 1):
//! the generic writers and deleters of `Database` and `Transaction` refuse every name under
//! `seen-base-key.`, the rows and the per-account lists alike, so no module removes a row and
//! reopens the replay of its first message, and no list is written past the room rule. A name that
//! only looks like the namespace is written and deleted. Real `SQLCipher` files.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use pigeon_store::error::StoreError;

use crate::shared::Profile;

const RESERVED: StoreError = StoreError::ReservedRecordName;

const NAMES: [&str; 5] = [
    "seen-base-key.v1.00000007.00000009.050101010101010101010101010101010101010101010101010101010101010101",
    "seen-base-key.list.v1.0000000000000000000000000000000000000000000000000000000000000000",
    "seen-base-key.v1.",
    "seen-base-key.",
    "seen-base-key.future.v9.x",
];

const NEIGHBOURS: [&str; 4] = [
    "seen-base-key",
    "Seen-base-key.v1.x",
    "seen_base_key.v1.x",
    "xseen-base-key.v1.x",
];

#[test]
fn every_generic_writer_of_the_database_refuses_a_seen_base_key_name_and_writes_nothing() {
    let profile = Profile::new();
    let database = &profile.database;
    for name in NAMES {
        assert_eq!(database.put(name, &[1]), Err(RESERVED), "{name}");
        assert_eq!(database.put_if_absent(name, &[1]), Err(RESERVED), "{name}");
        assert_eq!(
            database.replace_if(name, &[1], &[2]),
            Err(RESERVED),
            "{name}"
        );
        assert_eq!(database.get(name).unwrap(), None, "{name} was not written");
    }
}

#[test]
fn every_generic_writer_of_a_transaction_refuses_a_seen_base_key_name_and_rolls_back() {
    let profile = Profile::new();
    let database = &profile.database;
    for name in NAMES {
        let put_if_absent = database.transaction(|transaction| {
            transaction.put_if_absent("kept.if.committed", b"x")?;
            transaction.put_if_absent(name, &[1])
        });
        let replace_if =
            database.transaction(|transaction| transaction.replace_if(name, &[1], &[2]));

        assert_eq!(put_if_absent, Err(RESERVED), "{name}");
        assert_eq!(replace_if, Err(RESERVED), "{name}");
    }
    assert_eq!(database.get("kept.if.committed").unwrap(), None);
}

#[test]
fn every_generic_deleter_refuses_a_seen_base_key_name() {
    let profile = Profile::new();
    let database = &profile.database;
    for name in NAMES {
        assert_eq!(database.delete(name), Err(RESERVED), "{name}");
        assert_eq!(
            database.transaction(|transaction| transaction.delete(name)),
            Err(RESERVED),
            "{name}"
        );
        assert_eq!(
            database.transaction(|transaction| transaction.delete_if_present(name, "other")),
            Err(RESERVED),
            "{name}"
        );
    }
}

#[test]
fn a_name_that_only_looks_like_the_seen_base_key_namespace_is_written_and_deleted() {
    let profile = Profile::new();
    let database = &profile.database;
    for name in NEIGHBOURS {
        assert_eq!(database.put(name, b"x"), Ok(()), "{name}");
        assert_eq!(database.replace_if(name, b"x", b"y"), Ok(true), "{name}");
        assert_eq!(database.delete(name), Ok(()), "{name}");
        assert_eq!(database.get(name).unwrap(), None, "{name}");
    }
}
