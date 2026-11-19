// SPDX-License-Identifier: AGPL-3.0-only
//! The sessions namespace is closed to the generic writers (PS-952, ADR 0011
//! section 2.6, SL-PS881 F2). A row named `session.v1.<address>` is written only
//! by `SessionRows` (through `Session::commit_record`); `Database::put`,
//! `put_if_absent`, `replace_if` and the two writers of a `Transaction` refuse
//! the name before any SQL, so no caller can store a value whose first byte says
//! "send-ready" without the device-list fetch of rule R3. Real `SQLCipher`
//! files; the values are opaque to the store.

use pigeon_crypto::session::record::{SessionRecordAddress, SessionRecordStore as _};
use pigeon_store::database::Database;
use pigeon_store::error::{SessionError, StoreError};
use pigeon_store::sessions::{SessionRows, SessionTable, row_name};

use super::Profile;
use super::support::{address, device, stored};

/// What a session commit wrote: the row every test starts from.
const COMMITTED: &[u8] = b"\x01 committed by the table";
/// The value a caller tries to force into the row: byte 0 says send-ready.
const FLIPPED: &[u8] = b"\x02 flipped by a generic writer";

/// A profile whose table holds a row for a device, written the one allowed way,
/// and the address of that row.
fn profile_with_a_committed_row() -> (Profile, SessionRecordAddress) {
    let profile = Profile::new();
    let address = address(&device(1));
    profile
        .database
        .transaction(|transaction| {
            SessionRows::new(transaction)
                .write_record(&address, COMMITTED)
                .map_err(|_| StoreError::Session(SessionError::SessionRecordNotWritten))
        })
        .unwrap();
    (profile, address)
}

fn row(profile: &Profile, name: &str) -> Option<Vec<u8>> {
    profile
        .database
        .get(name)
        .unwrap()
        .map(|bytes| bytes.to_vec())
}

#[test]
fn database_put_refuses_a_session_row_and_leaves_the_stored_one() {
    let (profile, address) = profile_with_a_committed_row();
    let name = row_name(&address);

    let refused = profile.database.put(&name, FLIPPED);

    assert_eq!(
        refused,
        Err(StoreError::Session(SessionError::ReservedRecordName))
    );
    assert_eq!(row(&profile, &name).as_deref(), Some(COMMITTED));
}

#[test]
fn database_put_refuses_a_session_row_that_does_not_exist_yet() {
    let profile = Profile::new();
    let name = row_name(&address(&device(1)));

    let refused = profile.database.put(&name, FLIPPED);

    assert_eq!(
        refused,
        Err(StoreError::Session(SessionError::ReservedRecordName))
    );
    assert!(row(&profile, &name).is_none());
}

#[test]
fn database_put_if_absent_refuses_a_session_row() {
    let profile = Profile::new();
    let name = row_name(&address(&device(1)));

    let refused = profile.database.put_if_absent(&name, FLIPPED);

    assert_eq!(
        refused,
        Err(StoreError::Session(SessionError::ReservedRecordName))
    );
    assert!(row(&profile, &name).is_none());
}

#[test]
fn database_replace_if_refuses_a_session_row_and_leaves_the_stored_one() {
    let (profile, address) = profile_with_a_committed_row();
    let name = row_name(&address);

    let refused = profile.database.replace_if(&name, COMMITTED, FLIPPED);

    assert_eq!(
        refused,
        Err(StoreError::Session(SessionError::ReservedRecordName))
    );
    assert_eq!(row(&profile, &name).as_deref(), Some(COMMITTED));
}

#[test]
fn transaction_put_if_absent_refuses_a_session_row() {
    let profile = Profile::new();
    let name = row_name(&address(&device(1)));

    let refused = profile
        .database
        .transaction(|transaction| transaction.put_if_absent(&name, FLIPPED));

    assert_eq!(
        refused,
        Err(StoreError::Session(SessionError::ReservedRecordName))
    );
    assert!(row(&profile, &name).is_none());
}

#[test]
fn transaction_replace_if_refuses_a_session_row_and_leaves_the_stored_one() {
    let (profile, address) = profile_with_a_committed_row();
    let name = row_name(&address);

    let refused = profile
        .database
        .transaction(|transaction| transaction.replace_if(&name, COMMITTED, FLIPPED));

    assert_eq!(
        refused,
        Err(StoreError::Session(SessionError::ReservedRecordName))
    );
    assert_eq!(row(&profile, &name).as_deref(), Some(COMMITTED));
}

/// Every writer, tried on every name that starts with the prefix: the check is
/// on the value of the name, not on a name made by `row_name`.
fn assert_every_writer_refuses(database: &Database, name: &str) {
    assert_eq!(
        database.put(name, FLIPPED),
        Err(StoreError::Session(SessionError::ReservedRecordName)),
        "put {name}"
    );
    assert_eq!(
        database.put_if_absent(name, FLIPPED),
        Err(StoreError::Session(SessionError::ReservedRecordName)),
        "put_if_absent {name}"
    );
    assert_eq!(
        database.replace_if(name, COMMITTED, FLIPPED),
        Err(StoreError::Session(SessionError::ReservedRecordName)),
        "replace_if {name}"
    );
    assert_eq!(
        database.transaction(|transaction| transaction.put_if_absent(name, FLIPPED)),
        Err(StoreError::Session(SessionError::ReservedRecordName)),
        "transaction put_if_absent {name}"
    );
    assert_eq!(
        database.transaction(|transaction| transaction.replace_if(name, COMMITTED, FLIPPED)),
        Err(StoreError::Session(SessionError::ReservedRecordName)),
        "transaction replace_if {name}"
    );
    assert!(database.get(name).unwrap().is_none(), "{name}");
}

#[test]
fn a_hand_built_name_in_the_namespace_is_refused_by_every_writer() {
    let profile = Profile::new();
    let address = address(&device(1));

    for name in [
        "session.v1.".to_owned(),
        "session.v1.x".to_owned(),
        format!("session.v1.{}", address.as_str()),
        format!("session.v1.{}.extra", address.as_str()),
    ] {
        assert_every_writer_refuses(&profile.database, &name);
    }
}

#[test]
fn names_next_to_the_namespace_are_written_as_before() {
    let profile = Profile::new();

    for name in [
        "session.v0.x",
        "session.v2.x",
        "session.v1",
        "session.v10.x",
        "sessions.v1.x",
        "contact.v1.x",
        "x.session.v1.x",
    ] {
        profile.database.put(name, FLIPPED).unwrap();
        assert!(
            profile.database.put_if_absent(name, b"other").is_ok(),
            "{name}"
        );
        assert!(
            profile
                .database
                .replace_if(name, FLIPPED, COMMITTED)
                .unwrap(),
            "{name}"
        );
        assert_eq!(row(&profile, name).as_deref(), Some(COMMITTED), "{name}");
    }
}

#[test]
fn a_name_in_another_case_is_another_name_and_the_table_does_not_read_it() {
    let profile = Profile::new();
    let address = address(&device(1));
    let name = format!("SESSION.V1.{}", address.as_str());

    profile.database.put(&name, FLIPPED).unwrap();

    assert_eq!(row(&profile, &name).as_deref(), Some(FLIPPED));
    assert!(stored(&profile, &address).is_none());
    assert!(
        SessionTable::new(&profile.database)
            .read_record(&address)
            .unwrap()
            .is_none()
    );
}

#[test]
fn a_refusal_inside_a_transaction_rolls_back_the_writes_before_it() {
    let profile = Profile::new();
    let name = row_name(&address(&device(1)));

    let refused = profile.database.transaction(|transaction| {
        transaction.put_if_absent("contact.v1.earlier", b"written first")?;
        transaction.put_if_absent(&name, FLIPPED)
    });

    assert_eq!(
        refused,
        Err(StoreError::Session(SessionError::ReservedRecordName))
    );
    assert!(row(&profile, "contact.v1.earlier").is_none());
    assert!(row(&profile, &name).is_none());
}

#[test]
fn the_table_still_writes_its_rows_through_the_transaction_of_a_commit() {
    let (profile, address) = profile_with_a_committed_row();
    let name = row_name(&address);

    profile
        .database
        .transaction(|transaction| {
            SessionRows::new(transaction)
                .write_record(&address, b"\x02 the next record")
                .map_err(|_| StoreError::Session(SessionError::SessionRecordNotWritten))
        })
        .unwrap();

    assert_eq!(
        row(&profile, &name).as_deref(),
        Some(&b"\x02 the next record"[..])
    );
}

#[test]
fn the_refusal_names_neither_the_row_nor_the_value() {
    let profile = Profile::new();
    let address = address(&device(1));
    let name = row_name(&address);

    let refused = profile.database.put(&name, FLIPPED).unwrap_err();

    for text in [refused.to_string(), format!("{refused:?}")] {
        assert!(!text.contains(address.as_str()), "{text}");
        assert!(!text.contains("session.v1"), "{text}");
        assert!(!text.contains("flipped"), "{text}");
    }
}
