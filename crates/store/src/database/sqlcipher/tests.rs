// SPDX-License-Identifier: AGPL-3.0-only
//! The store on its one product backend: the conformance suite of the port,
//! and a transaction refused at its `begin` on a connection that read a failed
//! page. The connect, the policy, the thirteen operations and the
//! `cipher_status` check of every statement are tests of `pigeon-sqlcipher`.

use std::time::Duration;

use pigeon_sqlcipher::TestValue;

use super::planting::{SqlCipherStore, failed_copy};
use super::*;
use crate::database::conformance::{Planting, run_all};
use crate::database::{Database, Tables};
use crate::test_fixture::{new_database, real_keys};

/// A transaction on a connection that already read a failed page is refused
/// at its `begin`, after `BEGIN IMMEDIATE` ran: the guard rolls that write
/// transaction back at once, so its lock does not block every other writer of
/// the profile until the handle drops. A second connection to the same file
/// takes the write lock at once to show it.
#[test]
fn a_transaction_refused_at_its_begin_leaves_no_write_transaction_open() {
    let directory = tempfile::tempdir().expect("tempdir");
    let (_, key, _) = real_keys("refused begin unit test password");
    let (path, created) = new_database(&directory, &key);
    for index in 0..12 {
        created
            .put(&format!("row-{index:02}"), &[0x5a; 1000])
            .expect("put");
    }
    drop(created);
    let failed = failed_copy(&path, &key);
    let poisoned = SqlCipherBackend::connect(&failed, &key, Tables::Require).expect("connect");
    // The read of the failed page below the check: the status is 0 from then on.
    let _answer = poisoned.query_for_a_test("SELECT count(*) FROM records", &[]);
    assert_eq!(
        poisoned.query_for_a_test("PRAGMA cipher_status", &[]).ok(),
        Some(vec![vec![TestValue::Text("0".to_owned())]]),
        "the failed page was read"
    );
    let database = Database {
        backend: Box::new(poisoned),
        keys: key.record_keys().expect("record keys"),
    };

    assert_eq!(
        database.transaction(|_| Ok::<_, StoreError>(())),
        Err(StoreError::ContainerAuthentication)
    );
    let other = SqlCipherBackend::connect(&failed, &key, Tables::Require).expect("connect");
    other
        .set_busy_timeout_for_a_test(Duration::from_millis(50))
        .expect("busy timeout");
    assert_eq!(
        other.begin().err(),
        None,
        "the write transaction of the refused begin is still open"
    );
}

/// The conformance suite of the port on the product backend (ADR 0028
/// section 2.1); the page cases are tests of `pigeon-sqlcipher` and of
/// `record_set`.
#[test]
fn the_sqlcipher_backend_passes_the_conformance_suite() {
    let (_, key, _) = real_keys("sqlcipher conformance unit test password");
    run_all(
        &|| Box::new(SqlCipherStore::new(&key)) as Box<dyn Planting + '_>,
        &key,
    );
}
