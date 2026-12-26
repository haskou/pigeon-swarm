// SPDX-License-Identifier: AGPL-3.0-only
//! The delete guards of the record tables (decision D6 amended): a `BEFORE DELETE` trigger and
//! a `BEFORE UPDATE OF <primary key>` trigger refuse every delete and re-keying outside the
//! removal or purge helper, and `recursive_triggers` makes a `REPLACE` delete the conflicting
//! row through that same trigger. These are the behaviour tests that replace the source-text
//! statement scan.

use std::fmt::Write as _;

use rusqlite::{Connection, ErrorCode};

use super::RecordStoreError;
use super::bundle::BundleFetchOutcome;
use super::bundle::test_support::{Device, Node, prefix, revoking, set_of};
use super::delete_guard::{self, DELETE_FLAG_TABLE, GUARD_ABORT_MESSAGE, protected_tables};
use super::fixtures::{Directory, open_admission};
use super::identity_doc::AdmissionRefusal;
use super::identity_doc::IdentityDocStore as _;
use super::versioned::RecordPublishOutcome;

/// Alice has devices 1 and 2 with a bundle, a floor and a pool of two keys
/// each; Bob has device 1. Alice and Bob each have a profile, an admitted
/// row and a row of the changed members, so every protected table holds at least one row.
struct Fixture {
    node: Node,
    alice_devices: [Device; 2],
}

fn fixture() -> Fixture {
    let node = Node::new();
    let first = Device::new(1);
    let second = Device::new(2);
    let bobs = Device::new(1);
    node.alice_list(1, &set_of(&[&first, &second]));
    node.bob_list(1, &set_of(&[&bobs]));
    node.publish_bundle(&first, 1);
    node.publish_bundle(&second, 1);
    node.fill_pool(&first, 1, 2);
    node.fill_pool(&second, 1, 2);
    {
        let writer = node.docs.database_for_tests().writer();
        for kind in [1, 2] {
            writer
                .execute(
                    "INSERT INTO handle_records
                        (network_id, index_kind, index_key, account_id, published_at, record)
                     VALUES (x'6e6574', ?1, zeroblob(32), ?2, 1, x'00')",
                    rusqlite::params![kind, node.alice.account_id_bytes().as_slice()],
                )
                .unwrap();
        }
        for account in [&node.alice, &node.bob] {
            writer
                .execute(
                    "INSERT INTO profiles (account_id, record, format) VALUES (?1, x'00', 1)",
                    [account.account_id_bytes().as_slice()],
                )
                .unwrap();
            writer
                .execute(
                    "INSERT INTO admitted_identities (account_id) VALUES (?1)",
                    [account.account_id_bytes().as_slice()],
                )
                .unwrap();
            writer
                .execute(
                    "INSERT INTO member_changes (account_id) VALUES (?1)",
                    [account.account_id_bytes().as_slice()],
                )
                .unwrap();
        }
    }
    Fixture {
        node,
        alice_devices: [first, second],
    }
}

fn blob(bytes: &[u8]) -> String {
    let mut hex = String::with_capacity(2 * bytes.len());
    for byte in bytes {
        write!(hex, "{byte:02x}").unwrap();
    }
    format!("X'{hex}'")
}

fn is_guard_abort(error: &rusqlite::Error) -> bool {
    matches!(
        error,
        rusqlite::Error::SqliteFailure(failure, Some(message))
            if failure.code == ErrorCode::ConstraintViolation
                && message == GUARD_ABORT_MESSAGE
    )
}

/// Every row of `table`, as strings, sorted: the same multiset means the table
/// did not change.
fn snapshot(connection: &Connection, table: &str) -> Vec<String> {
    let mut statement = connection
        .prepare(&format!("SELECT * FROM {table}"))
        .unwrap();
    let columns = statement.column_count();
    let mut rows: Vec<String> = statement
        .query_map([], |row| {
            let mut cells = Vec::with_capacity(columns);
            for index in 0..columns {
                cells.push(format!("{:?}", row.get_ref(index)?));
            }
            Ok(cells.join("|"))
        })
        .unwrap()
        .map(Result::unwrap)
        .collect();
    rows.sort();
    rows
}

/// A connection to the file with the triggers of the file and nothing else: no
/// authorizer, so a refusal is the guard's and not the lock's.
fn triggers_only(fixture: &Fixture) -> Connection {
    let connection = fixture.node.raw();
    connection
        .execute_batch("PRAGMA recursive_triggers = ON;")
        .unwrap();
    connection
}

fn flag_rows(connection: &Connection) -> i64 {
    connection
        .query_row(
            &format!("SELECT count(*) FROM {DELETE_FLAG_TABLE}"),
            [],
            |row| row.get(0),
        )
        .unwrap()
}

/// The three replacing statements of one protected table, each with a row to
/// conflict with so that it deletes.
struct ReplaceCase {
    table: &'static str,
    insert_or_replace: String,
    replace_into: String,
    update_or_replace: String,
}

fn replace_cases(fixture: &Fixture) -> Vec<ReplaceCase> {
    let alice = blob(&fixture.node.alice.account_id_bytes());
    let bob = blob(&fixture.node.bob.account_id_bytes());
    let mut cases = Vec::new();

    for (table, columns) in [
        ("identity_docs", "account_id, record, format"),
        ("profiles", "account_id, record, format"),
    ] {
        cases.push(ReplaceCase {
            table,
            insert_or_replace: format!(
                "INSERT OR REPLACE INTO {table} ({columns}) VALUES ({alice}, x'00', 1)"
            ),
            replace_into: format!("REPLACE INTO {table} ({columns}) VALUES ({alice}, x'00', 1)"),
            update_or_replace: format!(
                "UPDATE OR REPLACE {table} SET account_id = {bob} WHERE account_id = {alice}"
            ),
        });
    }

    let key = "x'6e6574', 2, zeroblob(32)";
    cases.push(ReplaceCase {
        table: "handle_records",
        insert_or_replace: format!(
            "INSERT OR REPLACE INTO handle_records
                (network_id, index_kind, index_key, account_id, published_at, record)
             VALUES ({key}, {alice}, 1, x'00')"
        ),
        replace_into: format!(
            "REPLACE INTO handle_records
                (network_id, index_kind, index_key, account_id, published_at, record)
             VALUES ({key}, {alice}, 1, x'00')"
        ),
        // Moves the full-handle row onto the name row: the conflict is replaced.
        update_or_replace: format!(
            "UPDATE OR REPLACE handle_records SET index_kind = 2
             WHERE index_kind = 1 AND account_id = {alice}"
        ),
    });

    cases.push(ReplaceCase {
        table: "device_lists",
        insert_or_replace: format!(
            "INSERT OR REPLACE INTO device_lists (account_id, record, format, join_state)
             VALUES ({alice}, x'00', 1, x'00')"
        ),
        replace_into: format!(
            "REPLACE INTO device_lists (account_id, record, format, join_state)
             VALUES ({alice}, x'00', 1, x'00')"
        ),
        update_or_replace: format!(
            "UPDATE OR REPLACE device_lists SET account_id = {bob} WHERE account_id = {alice}"
        ),
    });

    cases.push(ReplaceCase {
        table: "handle_network_bytes",
        insert_or_replace: "INSERT OR REPLACE INTO handle_network_bytes (network_id, bytes)
                            VALUES (x'6e6574', 0)"
            .to_owned(),
        replace_into: "REPLACE INTO handle_network_bytes (network_id, bytes)
                       VALUES (x'6e6574', 0)"
            .to_owned(),
        update_or_replace: "UPDATE OR REPLACE handle_network_bytes SET network_id = x'6e6574'"
            .to_owned(),
    });

    cases.push(ReplaceCase {
        table: "admitted_identities",
        insert_or_replace: format!(
            "INSERT OR REPLACE INTO admitted_identities (account_id) VALUES ({alice})"
        ),
        replace_into: format!("REPLACE INTO admitted_identities (account_id) VALUES ({alice})"),
        update_or_replace: format!(
            "UPDATE OR REPLACE admitted_identities SET account_id = {bob} WHERE account_id = {alice}"
        ),
    });

    cases.push(ReplaceCase {
        table: "admitted_identity_counter",
        insert_or_replace: "INSERT OR REPLACE INTO admitted_identity_counter (singleton, admitted)
                            VALUES (1, 0)"
            .to_owned(),
        replace_into: "REPLACE INTO admitted_identity_counter (singleton, admitted) VALUES (1, 0)"
            .to_owned(),
        update_or_replace: "UPDATE OR REPLACE admitted_identity_counter SET singleton = 1"
            .to_owned(),
    });

    cases.push(ReplaceCase {
        table: "member_changes",
        insert_or_replace: format!(
            "INSERT OR REPLACE INTO member_changes (seq, account_id) VALUES (1, {alice})"
        ),
        replace_into: format!("REPLACE INTO member_changes (seq, account_id) VALUES (1, {alice})"),
        update_or_replace: "UPDATE OR REPLACE member_changes SET seq = 2 WHERE seq = 1".to_owned(),
    });

    cases.extend(device_cases(fixture));
    cases
}

/// The replacing statements of the tables of one device: bundles, floors,
/// pools and keys.
fn device_cases(fixture: &Fixture) -> Vec<ReplaceCase> {
    let alice = blob(&fixture.node.alice.account_id_bytes());
    let first = blob(&fixture.alice_devices[0].public.serialize());
    let second = blob(&fixture.alice_devices[1].public.serialize());
    let mut cases = Vec::new();

    cases.push(ReplaceCase {
        table: "device_bundles",
        insert_or_replace: format!(
            "INSERT OR REPLACE INTO device_bundles (account_id, device_id, writer_key, record)
             VALUES ({alice}, 1, {first}, x'00')"
        ),
        replace_into: format!(
            "REPLACE INTO device_bundles (account_id, device_id, writer_key, record)
             VALUES ({alice}, 1, {first}, x'00')"
        ),
        update_or_replace: format!(
            "UPDATE OR REPLACE device_bundles SET device_id = 2
             WHERE account_id = {alice} AND device_id = 1"
        ),
    });

    cases.push(ReplaceCase {
        table: "device_floors",
        insert_or_replace: format!(
            "INSERT OR REPLACE INTO device_floors
                 (account_id, device_key, bundle_version, batch_sequence)
             VALUES ({alice}, {first}, NULL, NULL)"
        ),
        replace_into: format!(
            "REPLACE INTO device_floors
                 (account_id, device_key, bundle_version, batch_sequence)
             VALUES ({alice}, {first}, NULL, NULL)"
        ),
        update_or_replace: format!(
            "UPDATE OR REPLACE device_floors SET device_key = {second}
             WHERE account_id = {alice} AND device_key = {first}"
        ),
    });

    cases.push(ReplaceCase {
        table: "prekey_pools",
        insert_or_replace: format!(
            "INSERT OR REPLACE INTO prekey_pools (account_id, device_id, writer_key, body_digest, rejected)
             VALUES ({alice}, 1, {first}, zeroblob(32), 0)"
        ),
        replace_into: format!(
            "REPLACE INTO prekey_pools (account_id, device_id, writer_key, body_digest, rejected)
             VALUES ({alice}, 1, {first}, zeroblob(32), 0)"
        ),
        update_or_replace: format!(
            "UPDATE OR REPLACE prekey_pools SET device_id = 2
             WHERE account_id = {alice} AND device_id = 1"
        ),
    });

    let one_key = format!(
        "SELECT position, account_id, device_id, prekey_id, public_key
         FROM one_time_prekeys WHERE account_id = {alice} ORDER BY position LIMIT 1"
    );
    let columns = "position, account_id, device_id, prekey_id, public_key";
    cases.push(ReplaceCase {
        table: "one_time_prekeys",
        insert_or_replace: format!(
            "INSERT OR REPLACE INTO one_time_prekeys ({columns}) {one_key}"
        ),
        replace_into: format!("REPLACE INTO one_time_prekeys ({columns}) {one_key}"),
        update_or_replace: format!(
            "UPDATE OR REPLACE one_time_prekeys
             SET position = (SELECT max(position) FROM one_time_prekeys WHERE account_id = {alice})
             WHERE position = (SELECT min(position) FROM one_time_prekeys WHERE account_id = {alice})"
        ),
    });

    cases
}

#[test]
fn the_replace_cases_cover_exactly_the_protected_tables() {
    let fixture = fixture();
    let writer = fixture.node.docs.database_for_tests().writer();

    let mut covered: Vec<String> = replace_cases(&fixture)
        .iter()
        .map(|case| case.table.to_owned())
        .collect();
    let mut protected = protected_tables(&writer).unwrap();
    covered.sort();
    protected.sort();

    // A table with a case but no guard, or with a guard but no case, fails.
    assert_eq!(covered, protected);
    assert!(
        protected.contains(&"admitted_identity_counter".to_owned()),
        "the quota counter is guarded: {protected:?}"
    );
}

#[test]
fn a_change_of_a_primary_key_column_is_refused_outside_a_helper_for_every_table() {
    let fixture = fixture();
    let writer = triggers_only(&fixture);

    for table in protected_tables(&writer).unwrap() {
        let key_columns: Vec<String> = fixture
            .node
            .raw()
            .prepare("SELECT name FROM pragma_table_info(?1) WHERE pk > 0")
            .unwrap()
            .query_map([&table], |row| row.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert!(!key_columns.is_empty(), "{table} has no primary key");
        for column in key_columns {
            let before = snapshot(&writer, &table);
            // Even a change to the same value is a change of the key.
            let error = writer
                .execute(&format!("UPDATE {table} SET {column} = {column}"), [])
                .unwrap_err();
            assert!(is_guard_abort(&error), "{table}.{column}: {error}");
            assert_eq!(snapshot(&writer, &table), before, "{table}.{column}");
        }
    }
}

#[test]
fn a_plain_update_of_an_admitted_account_is_refused_and_a_helper_may_do_it() {
    let fixture = fixture();
    let mut writer = fixture.node.docs.database_for_tests().writer();
    let alice = fixture.node.alice.account_id_bytes();
    let before = snapshot(&writer, "admitted_identities");

    let error = writer
        .execute(
            "UPDATE admitted_identities SET account_id = zeroblob(32) WHERE account_id = ?1",
            [alice.as_slice()],
        )
        .unwrap_err();
    assert!(is_guard_abort(&error), "{error}");
    assert_eq!(snapshot(&writer, "admitted_identities"), before);

    let transaction = writer.transaction().unwrap();
    let moved = delete_guard::with_deletes(&transaction, || {
        Ok(transaction.execute(
            "UPDATE admitted_identities SET account_id = zeroblob(32) WHERE account_id = ?1",
            [alice.as_slice()],
        )?)
    })
    .unwrap();
    assert_eq!(moved, 1);
}

#[test]
fn a_plain_delete_of_every_protected_table_is_refused_outside_a_helper() {
    let fixture = fixture();
    let writer = triggers_only(&fixture);

    for table in protected_tables(&writer).unwrap() {
        let before = snapshot(&writer, &table);
        assert!(!before.is_empty(), "{table} has no row to delete");
        let error = writer
            .execute(&format!("DELETE FROM {table}"), [])
            .unwrap_err();
        assert!(is_guard_abort(&error), "{table}: {error}");
        assert_eq!(snapshot(&writer, &table), before, "{table} changed");
    }
}

#[test]
fn every_replace_form_is_refused_outside_a_helper_and_changes_nothing() {
    let fixture = fixture();
    let writer = triggers_only(&fixture);

    for case in replace_cases(&fixture) {
        for statement in [
            &case.insert_or_replace,
            &case.replace_into,
            &case.update_or_replace,
        ] {
            let before = snapshot(&writer, case.table);
            let error = writer.execute(statement, []).unwrap_err();
            assert!(
                is_guard_abort(&error),
                "{}: {statement}: {error}",
                case.table
            );
            assert_eq!(
                snapshot(&writer, case.table),
                before,
                "{}: {statement}",
                case.table
            );
        }
    }
}

#[test]
fn a_plain_delete_inside_a_helper_is_allowed_and_the_flag_is_gone_after_commit() {
    let fixture = fixture();
    let mut writer = fixture.node.docs.database_for_tests().writer();
    let transaction = writer.transaction().unwrap();
    let deleted = delete_guard::with_deletes(&transaction, || {
        Ok(transaction.execute(
            "DELETE FROM profiles WHERE account_id = ?1",
            [fixture.node.alice.account_id_bytes().as_slice()],
        )?)
    })
    .unwrap();
    assert_eq!(deleted, 1);
    transaction.commit().unwrap();

    assert_eq!(fixture.node.rows("profiles", &fixture.node.alice), 0);
    assert_eq!(flag_rows(&writer), 0);
}

#[test]
fn a_replace_inside_a_helper_is_allowed_and_leaves_no_flag() {
    let fixture = fixture();
    let mut writer = fixture.node.docs.database_for_tests().writer();
    let before = snapshot(&writer, "admitted_identities");
    let transaction = writer.transaction().unwrap();
    let replaced = delete_guard::with_deletes(&transaction, || {
        Ok(transaction.execute(
            "INSERT OR REPLACE INTO admitted_identities (account_id) VALUES (?1)",
            [fixture.node.alice.account_id_bytes().as_slice()],
        )?)
    })
    .unwrap();
    assert_eq!(replaced, 1);
    transaction.commit().unwrap();

    assert_eq!(snapshot(&writer, "admitted_identities"), before);
    assert_eq!(flag_rows(&writer), 0);
}

#[test]
fn a_rolled_back_transaction_takes_the_flag_with_it_and_a_later_replace_still_aborts() {
    let fixture = fixture();
    // The writer is locked and cannot write the flag outside a helper, so a
    // helper that never got to clear it is modelled on a plain connection.
    let mut buggy = triggers_only(&fixture);
    {
        let transaction = buggy.transaction().unwrap();
        transaction
            .execute(
                &format!("INSERT INTO {DELETE_FLAG_TABLE} (singleton) VALUES (1)"),
                [],
            )
            .unwrap();
        transaction
            .execute(
                "DELETE FROM profiles WHERE account_id = ?1",
                [fixture.node.alice.account_id_bytes().as_slice()],
            )
            .unwrap();
        // Dropped without a commit: SQLite rolls it back.
    }

    let writer = fixture.node.docs.database_for_tests().writer();
    assert_eq!(flag_rows(&writer), 0);
    assert_eq!(fixture.node.rows("profiles", &fixture.node.alice), 1);
    let error = writer
        .execute(
            &format!(
                "INSERT OR REPLACE INTO profiles (account_id, record, format)
                 VALUES ({}, x'00', 1)",
                blob(&fixture.node.alice.account_id_bytes())
            ),
            [],
        )
        .unwrap_err();
    assert!(is_guard_abort(&error), "{error}");
}

#[test]
fn a_helper_whose_body_fails_still_clears_the_flag() {
    let fixture = fixture();
    let mut writer = fixture.node.docs.database_for_tests().writer();
    let transaction = writer.transaction().unwrap();

    let result: Result<(), RecordStoreError> =
        delete_guard::with_deletes(&transaction, || Err(RecordStoreError::CorruptRecord));

    assert!(matches!(result, Err(RecordStoreError::CorruptRecord)));
    assert_eq!(flag_rows(&transaction), 0);
    // Committing anyway holds no flag: a delete is refused again.
    transaction.commit().unwrap();
    let error = writer.execute("DELETE FROM profiles", []).unwrap_err();
    assert!(is_guard_abort(&error), "{error}");
}

#[test]
fn a_helper_flag_cannot_be_set_outside_a_transaction() {
    let fixture = fixture();
    let writer = fixture.node.docs.database_for_tests().writer();

    let result = delete_guard::with_deletes(&writer, || Ok(()));

    assert!(matches!(
        result,
        Err(RecordStoreError::DeleteGuardOutsideTransaction)
    ));
    assert_eq!(flag_rows(&writer), 0);
}

#[test]
fn the_flag_of_one_connections_helper_is_not_seen_by_another_connection() {
    let fixture = fixture();
    let mut writer = fixture.node.docs.database_for_tests().writer();
    let transaction = writer.transaction().unwrap();

    delete_guard::with_deletes(&transaction, || {
        assert_eq!(flag_rows(&transaction), 1);
        let reader = fixture.node.docs.database_for_tests().reader();
        assert_eq!(flag_rows(&reader), 0);
        assert_eq!(flag_rows(&fixture.node.raw()), 0);
        Ok(())
    })
    .unwrap();
}

#[test]
fn an_upsert_updates_in_place_and_needs_no_helper_flag() {
    let fixture = fixture();
    let writer = fixture.node.docs.database_for_tests().writer();
    let before: Vec<u8> = writer
        .query_row(
            "SELECT record FROM profiles WHERE account_id = ?1",
            [fixture.node.alice.account_id_bytes().as_slice()],
            |row| row.get(0),
        )
        .unwrap();

    writer
        .execute(
            "INSERT INTO profiles (account_id, record, format) VALUES (?1, x'01', 1)
             ON CONFLICT (account_id) DO UPDATE SET record = excluded.record",
            [fixture.node.alice.account_id_bytes().as_slice()],
        )
        .unwrap();

    let after: Vec<u8> = writer
        .query_row(
            "SELECT record FROM profiles WHERE account_id = ?1",
            [fixture.node.alice.account_id_bytes().as_slice()],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(after, vec![1]);
    assert_ne!(
        before, after,
        "the row was updated, not deleted and inserted"
    );
    assert_eq!(flag_rows(&writer), 0);
}

#[test]
fn a_replace_bypasses_the_guard_only_when_recursive_triggers_is_off() {
    let fixture = fixture();
    // A plain connection does not go through `RecordDatabase::open` and keeps
    // SQLite's default: this is the mutation that shows why the pragma matters.
    let raw = fixture.node.raw();
    let enabled: i64 = raw
        .query_row("PRAGMA recursive_triggers", [], |row| row.get(0))
        .unwrap();
    assert_eq!(enabled, 0);

    let statement = format!(
        "INSERT OR REPLACE INTO profiles (account_id, record, format)
         VALUES ({}, x'00', 1)",
        blob(&fixture.node.alice.account_id_bytes())
    );
    raw.execute(&statement, []).unwrap();

    let writer = fixture.node.docs.database_for_tests().writer();
    let error = writer.execute(&statement, []).unwrap_err();
    assert!(is_guard_abort(&error), "{error}");
}

fn admitted_rows(directory: &Directory) -> i64 {
    directory
        .raw()
        .query_row("SELECT count(*) FROM admitted_identities", [], |row| {
            row.get(0)
        })
        .unwrap()
}

fn admitted_counter(directory: &Directory) -> i64 {
    directory
        .raw()
        .query_row(
            "SELECT admitted FROM admitted_identity_counter WHERE singleton = 1",
            [],
            |row| row.get(0),
        )
        .unwrap()
}

#[test]
fn replace_cannot_free_the_admitted_place_of_a_full_node() {
    let directory = Directory::with_admission(open_admission(1, "net"));
    let alice = directory.alice.account_id_bytes();
    assert!(matches!(
        directory
            .docs
            .publish_from_client(&directory.alice.doc(1, &["net"]))
            .unwrap(),
        RecordPublishOutcome::Accepted { .. }
    ));
    assert_eq!(
        (admitted_rows(&directory), admitted_counter(&directory)),
        (1, 1)
    );

    let writer = directory.docs.database_for_tests().writer();
    for statement in [
        format!(
            "INSERT OR REPLACE INTO identity_docs (account_id, record, format)
             VALUES ({}, x'00', 1)",
            blob(&alice)
        ),
        format!(
            "REPLACE INTO identity_docs (account_id, record, format)
             VALUES ({}, x'00', 1)",
            blob(&alice)
        ),
        format!(
            "INSERT OR REPLACE INTO admitted_identities (account_id) VALUES ({})",
            blob(&alice)
        ),
        format!(
            "REPLACE INTO admitted_identities (account_id) VALUES ({})",
            blob(&alice)
        ),
    ] {
        let error = writer.execute(&statement, []).unwrap_err();
        assert!(is_guard_abort(&error), "{statement}: {error}");
    }
    assert_eq!(
        (admitted_rows(&directory), admitted_counter(&directory)),
        (1, 1)
    );
    assert_eq!(
        directory
            .docs
            .publish_from_client(&directory.bob.doc(1, &["net"]))
            .unwrap(),
        RecordPublishOutcome::Refused(AdmissionRefusal::QuotaExceeded),
        "the place was not freed"
    );
}

#[test]
fn the_identity_doc_delete_trigger_chain_runs_only_through_the_removal_helper() {
    let directory = Directory::with_admission(open_admission(1, "net"));
    let alice = directory.alice.account_id_bytes();
    let bob = directory.bob.account_id_bytes();
    assert!(matches!(
        directory
            .docs
            .publish_from_client(&directory.alice.doc(1, &["net"]))
            .unwrap(),
        RecordPublishOutcome::Accepted { .. }
    ));
    assert_eq!(
        (admitted_rows(&directory), admitted_counter(&directory)),
        (1, 1)
    );

    // The direct delete is refused, so it cannot free the place or run the
    // `AFTER DELETE` chain that removes the admitted row.
    let writer = directory.docs.database_for_tests().writer();
    let error = writer
        .execute(
            "DELETE FROM identity_docs WHERE account_id = ?1",
            [alice.as_slice()],
        )
        .unwrap_err();
    assert!(is_guard_abort(&error), "{error}");
    assert_eq!(
        (admitted_rows(&directory), admitted_counter(&directory)),
        (1, 1)
    );

    // The removal helper deletes the document; the chain frees the place and
    // the counter, and the next account takes it.
    drop(writer);
    assert!(directory.docs.remove_account(&alice).unwrap());
    assert_eq!(
        (admitted_rows(&directory), admitted_counter(&directory)),
        (0, 0)
    );
    assert!(matches!(
        directory
            .docs
            .publish_from_client(&directory.bob.doc(1, &["net"]))
            .unwrap(),
        RecordPublishOutcome::Accepted { .. }
    ));
    assert_eq!(
        (admitted_rows(&directory), admitted_counter(&directory)),
        (1, 1)
    );
    assert_eq!(directory.rows("identity_docs", &bob), 1);
}

#[test]
fn no_helper_leaves_the_flag_behind_after_it_commits() {
    let fixture = fixture();
    let node = &fixture.node;
    let [first, second] = &fixture.alice_devices;

    // Serving a key deletes it through a helper.
    assert!(matches!(
        node.fetch(second.device_id().get(), Some(prefix(1)), 0),
        BundleFetchOutcome::Served { .. }
    ));
    assert_eq!(flag_rows(&node.raw()), 0);

    // A device list that revokes `second` purges what its key wrote.
    node.alice_list(2, &revoking(set_of(&[first, second]), second));
    assert_eq!(flag_rows(&node.raw()), 0);

    // A pool of a key that lost a purge race is replaced by the new holder's
    // (`delete_keys`).
    let stale = Device::new(first.device_id().get());
    node.raw()
        .execute(
            "UPDATE prekey_pools SET writer_key = ?3 WHERE account_id = ?1 AND device_id = ?2",
            rusqlite::params![
                node.alice.account_id_bytes().as_slice(),
                first.device_id().get(),
                stale.public.serialize().as_slice()
            ],
        )
        .unwrap();
    assert_eq!(node.fill_pool(first, 5, 2), 2);
    assert_eq!(flag_rows(&node.raw()), 0);

    // The removal of the account deletes every record of it.
    assert!(
        node.docs
            .remove_account(&node.alice.account_id_bytes())
            .unwrap()
    );
    assert_eq!(flag_rows(&node.raw()), 0);
    let error = node
        .docs
        .database_for_tests()
        .writer()
        .execute("DELETE FROM profiles", [])
        .unwrap_err();
    assert!(is_guard_abort(&error), "{error}");
}
