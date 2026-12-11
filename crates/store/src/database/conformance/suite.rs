// SPDX-License-Identifier: AGPL-3.0-only
//! The cases of the conformance suite. Each runs on a new store and reports a
//! failure by a panic that names what it saw.

use std::sync::{Arc, Mutex, PoisonError};

use pigeon_crypto::local_protection::database_key::DatabaseKey;

use super::Planting;
use super::recording::{Recording, operations};
use crate::database::{Database, RawRow, RecordBackend, Tables};
use crate::error::StoreError;
use crate::sessions::NAME_PREFIX;

/// One case: a store of the backend under test and the database key.
type Case = fn(&dyn Planting, &DatabaseKey);

/// The cases, by the rule each proves.
pub(super) const CASES: &[(&str, Case)] = &[
    ("a created store reopens and reads its records", reopens),
    (
        "a creation over a store that holds rows is refused",
        create_over_rows,
    ),
    ("put replaces the value a read finds", put_replaces),
    ("put_if_absent writes only where no row is", put_if_absent),
    ("replace_if replaces only the expected value", replace_if),
    ("delete removes the row and the reopen still checks", delete),
    (
        "delete_if_present needs its required row",
        delete_if_present,
    ),
    ("a range is first <= name < end", range_bounds),
    (
        "names_with_prefix lists the names in byte order",
        names_with_prefix,
    ),
    (
        "sum_value_lengths adds the stored lengths of a range",
        sum_value_lengths,
    ),
    (
        "a failed transaction stores no row and no head",
        all_or_nothing,
    ),
    ("a read sees the writes of its own transaction", own_writes),
    (
        "begin excludes a second writer until the commit",
        begin_excludes,
    ),
    (
        "put_if_absent and replace_if run inside one begin",
        compare_and_swap_inside_begin,
    ),
    (
        "the sessions namespace is refused above the backend",
        reserved_names,
    ),
    (
        "an older row put back alone fails the next open",
        old_row_put_back,
    ),
    (
        "a row removed below the store fails the next open",
        removed_row,
    ),
    (
        "another record's row under its own tag fails its read",
        foreign_row,
    ),
    ("a head older than the rows fails the open", older_head),
    (
        "every operation refuses a row that does not match its tag",
        mismatched_row,
    ),
    (
        "a failed container is an error and no value",
        failed_container,
    ),
];

/// The value of `result`, or a panic that names `what` and the error.
fn ok<T>(result: Result<T, StoreError>, what: &str) -> T {
    result.unwrap_or_else(|error| panic!("{what}: {error}"))
}

/// The error of `result`, or a panic that names `what`.
fn error<T>(result: Result<T, StoreError>, what: &str) -> StoreError {
    result.err().unwrap_or_else(|| panic!("{what}: succeeded"))
}

/// A new store, made through [`Database::with_backend`].
fn create(store: &dyn Planting, key: &DatabaseKey) -> Database {
    let backend = ok(
        store.handle(Tables::Create),
        "a handle that makes the store",
    );
    ok(
        Database::with_backend(backend, key, Tables::Create),
        "the creation",
    )
}

/// The store opened again, with its open check.
fn reopen(store: &dyn Planting, key: &DatabaseKey) -> Result<Database, StoreError> {
    Database::with_backend(store.handle(Tables::Require)?, key, Tables::Require)
}

/// A handle for the raw reads of a case.
fn raw(store: &dyn Planting) -> Box<dyn RecordBackend> {
    ok(store.handle(Tables::Require), "a raw handle")
}

fn value(database: &Database, name: &str) -> Option<Vec<u8>> {
    ok(database.get(name), name).map(|value| value.to_vec())
}

/// A row the store never tagged, for the raw operations.
fn planted_row() -> RawRow {
    RawRow {
        seq: 1,
        tag: [3; crate::database::TAG_LEN],
        value: zeroize::Zeroizing::new(b"raw".to_vec()),
    }
}

fn reopens(store: &dyn Planting, key: &DatabaseKey) {
    ok(create(store, key).put("kept", b"value"), "put");
    let reopened = ok(reopen(store, key), "the reopen");
    assert_eq!(value(&reopened, "kept").as_deref(), Some(&b"value"[..]));
    assert!(store.handle(Tables::Create).is_err(), "a second creation");
}

fn create_over_rows(store: &dyn Planting, key: &DatabaseKey) {
    ok(create(store, key).put("kept", b"value"), "put");
    // A creation writes the head of the empty set before its open check, so
    // rows that are already there no longer sum to the head.
    let over = ok(store.handle(Tables::Require), "a handle on the full store");
    let refused = Database::with_backend(over, key, Tables::Create);
    assert_eq!(
        error(refused, "creation"),
        StoreError::RecordSetAuthentication
    );
}

fn put_replaces(store: &dyn Planting, key: &DatabaseKey) {
    let database = create(store, key);
    assert_eq!(value(&database, "name"), None, "before the put");
    ok(database.put("name", b"one"), "first put");
    assert_eq!(value(&database, "name").as_deref(), Some(&b"one"[..]));
    ok(database.put("name", b"two"), "second put");
    assert_eq!(value(&database, "name").as_deref(), Some(&b"two"[..]));
    assert_eq!(value(&database, "other"), None, "another name");
    ok(reopen(store, key), "the reopen");
}

fn put_if_absent(store: &dyn Planting, key: &DatabaseKey) {
    let database = create(store, key);
    assert!(ok(database.put_if_absent("name", b"one"), "first"));
    assert!(!ok(database.put_if_absent("name", b"two"), "second"));
    assert_eq!(value(&database, "name").as_deref(), Some(&b"one"[..]));
    ok(reopen(store, key), "the reopen");
}

fn replace_if(store: &dyn Planting, key: &DatabaseKey) {
    let database = create(store, key);
    assert!(!ok(database.replace_if("name", b"one", b"two"), "absent"));
    assert_eq!(value(&database, "name"), None, "no row made");
    ok(database.put("name", b"one"), "put");
    assert!(!ok(database.replace_if("name", b"other", b"two"), "other"));
    assert_eq!(value(&database, "name").as_deref(), Some(&b"one"[..]));
    assert!(ok(database.replace_if("name", b"one", b"two"), "expected"));
    assert_eq!(value(&database, "name").as_deref(), Some(&b"two"[..]));
    ok(reopen(store, key), "the reopen");
}

fn delete(store: &dyn Planting, key: &DatabaseKey) {
    let database = create(store, key);
    ok(database.put("gone", b"one"), "put");
    ok(database.put("kept", b"two"), "put");
    ok(database.delete("gone"), "delete");
    assert_eq!(value(&database, "gone"), None, "deleted");
    assert!(
        ok(raw(store).read_row("gone"), "raw read").is_none(),
        "no row left below the store"
    );
    let handle = raw(store);
    assert!(!ok(handle.remove_row("gone"), "remove of no row"), "no row");
    ok(handle.write_row("raw", &planted_row()), "raw write");
    assert!(ok(handle.remove_row("raw"), "remove of a row"), "a row");
    drop(handle);
    let reopened = ok(reopen(store, key), "the reopen");
    assert_eq!(value(&reopened, "kept").as_deref(), Some(&b"two"[..]));
}

fn delete_if_present(store: &dyn Planting, key: &DatabaseKey) {
    let database = create(store, key);
    ok(database.put("old", b"one"), "put");
    let removed = database.transaction(|transaction| {
        let without = transaction.delete_if_present("old", "successor")?;
        transaction.put_if_absent("successor", b"two")?;
        let with = transaction.delete_if_present("old", "successor")?;
        Ok::<_, StoreError>((without, with))
    });
    assert_eq!(ok(removed, "transaction"), (false, true));
    assert_eq!(value(&database, "old"), None);
    ok(reopen(store, key), "the reopen");
}

fn range_bounds(store: &dyn Planting, key: &DatabaseKey) {
    let database = create(store, key);
    for name in ["r-a", "r-b", "r-c", "r-d"] {
        ok(database.put(name, name.as_bytes()), name);
    }
    let names = |rows: Vec<(String, RawRow)>| -> Vec<String> {
        rows.into_iter().map(|(name, _)| name).collect()
    };
    let handle = raw(store);
    assert_eq!(
        names(ok(handle.rows_in_range("r-b", "r-d"), "range")),
        ["r-b", "r-c"]
    );
    assert!(ok(handle.rows_in_range("r-d", "r-b"), "reversed").is_empty());
    drop(handle);
    let removed = database.transaction(|transaction| transaction.delete_name_range("r-b", "r-d"));
    assert_eq!(ok(removed, "range removal"), 2);
    assert_eq!(
        ok(database.names_with_prefix("r-"), "names"),
        ["r-a", "r-d"]
    );
    ok(reopen(store, key), "the reopen");
}

fn names_with_prefix(store: &dyn Planting, key: &DatabaseKey) {
    let database = create(store, key);
    for name in ["p-b", "p-a", "q-a", "p", "o-p-a"] {
        ok(database.put(name, b"v"), name);
    }
    assert_eq!(
        ok(database.names_with_prefix("p-"), "names"),
        ["p-a", "p-b"]
    );
    // The edges of the range: the prefix itself and the largest character are
    // under it; the next character after the prefix, and shorter names, are not.
    for name in [
        "e-",
        "e-a",
        "e-\u{10FFFF}",
        "e.",
        "e,",
        "e",
        "d-z",
        "z\u{10FFFF}",
        "z\u{10FFFF}b",
        "{",
        "za",
    ] {
        ok(database.put(name, b"v"), name);
    }
    assert_eq!(
        ok(database.names_with_prefix("e-"), "edges"),
        ["e-", "e-a", "e-\u{10FFFF}"]
    );
    assert_eq!(
        ok(
            database.names_with_prefix("z\u{10FFFF}"),
            "largest character"
        ),
        ["z\u{10FFFF}", "z\u{10FFFF}b"]
    );
    assert_eq!(
        ok(database.names_with_prefix("e-b"), "none"),
        Vec::<String>::new()
    );
    let all = ok(database.names_with_prefix(""), "empty prefix");
    for name in ["p-a", "q-a", "{", "za"] {
        assert!(all.iter().any(|held| held == name), "{name}");
    }
}

fn sum_value_lengths(store: &dyn Planting, key: &DatabaseKey) {
    let database = create(store, key);
    let handle = raw(store);
    assert_eq!(ok(handle.sum_value_lengths("s-", "s."), "empty"), 0);
    for (name, bytes) in [("s-1", 3), ("s-2", 5), ("s.", 7), ("s,", 11), ("s-", 13)] {
        ok(database.put(name, &vec![0xAB; bytes]), name);
    }
    // `s-` and `s-1` and `s-2` are inside `s-` to `s.`; `s.` and `s,` are not.
    assert_eq!(ok(handle.sum_value_lengths("s-", "s."), "range"), 21);
    assert_eq!(ok(handle.sum_value_lengths("s-1", "s-2"), "one row"), 3);
    assert_eq!(ok(handle.sum_value_lengths("s.", "s-"), "reversed"), 0);
    // The sum reads the stored value, so a replaced value counts at its new length.
    ok(database.put("s-1", &[1]), "replace");
    assert_eq!(
        ok(handle.sum_value_lengths("s-", "s."), "after replace"),
        19
    );
}

fn all_or_nothing(store: &dyn Planting, key: &DatabaseKey) {
    let database = create(store, key);
    let head = ok(raw(store).read_head(), "head");
    let failed = database.transaction(|transaction| {
        transaction.put_if_absent("n-1", b"one")?;
        transaction.put_if_absent("n-2", b"two")?;
        Err::<(), _>(StoreError::RecordSetAuthentication)
    });
    assert!(failed.is_err(), "the closure failed");
    assert_eq!(value(&database, "n-1"), None, "no row of the failed one");
    assert!(ok(raw(store).read_head(), "head") == head, "head unchanged");
    let stored = database.transaction(|transaction| {
        transaction.put_if_absent("n-1", b"one")?;
        transaction.put_if_absent("n-2", b"two")
    });
    assert!(ok(stored, "transaction"));
    let reopened = ok(reopen(store, key), "the reopen after the commit");
    assert_eq!(value(&reopened, "n-2").as_deref(), Some(&b"two"[..]));
}

fn own_writes(store: &dyn Planting, key: &DatabaseKey) {
    let database = create(store, key);
    let seen = database.transaction(|transaction| {
        transaction.put_if_absent("own", b"one")?;
        transaction.get("own")
    });
    assert_eq!(
        ok(seen, "transaction").as_deref().map(Vec::as_slice),
        Some(&b"one"[..])
    );
    let handle = raw(store);
    ok(handle.begin(), "begin");
    ok(handle.write_row("raw", &planted_row()), "raw write");
    assert!(
        ok(handle.read_row("raw"), "read").is_some(),
        "own write seen"
    );
    ok(handle.rollback(), "rollback");
    assert!(ok(handle.read_row("raw"), "read").is_none(), "rolled back");
}

fn begin_excludes(store: &dyn Planting, key: &DatabaseKey) {
    drop(create(store, key));
    let (first, second) = (raw(store), raw(store));
    ok(first.begin(), "first begin");
    ok(first.write_row("open", &planted_row()), "a write inside");
    assert!(
        second.begin().is_err(),
        "a second writer while the first holds"
    );
    // Beside the open transaction a handle reads the committed rows only, and
    // neither writes nor commits.
    assert!(
        ok(second.read_row("open"), "a read beside").is_none(),
        "a second handle sees an uncommitted row"
    );
    assert!(
        second.write_row("beside", &planted_row()).is_err(),
        "a write beside the open transaction"
    );
    assert!(
        second.commit().is_err(),
        "a commit of the transaction of another handle"
    );
    ok(first.commit(), "commit");
    ok(second.begin(), "second begin after the commit");
    ok(second.rollback(), "rollback");
    // A handle that goes away inside its transaction gives up the lock.
    ok(first.begin(), "begin again");
    drop(first);
    ok(second.begin(), "begin after the holder went away");
    ok(second.rollback(), "rollback");
}

fn compare_and_swap_inside_begin(store: &dyn Planting, key: &DatabaseKey) {
    drop(create(store, key));
    let log = Arc::new(Mutex::new(Vec::new()));
    let recording = Recording {
        inner: raw(store),
        log: Arc::clone(&log),
    };
    let database = ok(
        Database::with_backend(Box::new(recording), key, Tables::Require),
        "open",
    );
    let take = || {
        operations(&std::mem::take(
            &mut *log.lock().unwrap_or_else(PoisonError::into_inner),
        ))
    };
    take();
    assert!(ok(database.put_if_absent("cas", b"one"), "put_if_absent"));
    let put = take();
    assert!(ok(database.replace_if("cas", b"one", b"two"), "replace_if"));
    let replace = take();
    for (operation, log) in [("put_if_absent", put), ("replace_if", replace)] {
        assert_eq!(log.first(), Some(&"begin"), "{operation}: {log:?}");
        assert_eq!(log.last(), Some(&"commit"), "{operation}: {log:?}");
        let inside = &log[1..log.len() - 1];
        for step in ["read_row", "write_row", "write_head"] {
            assert!(inside.contains(&step), "{operation}: {log:?}");
        }
        assert!(
            !inside
                .iter()
                .any(|step| ["begin", "commit", "rollback"].contains(step)),
            "{operation}: {log:?}"
        );
    }
}

fn reserved_names(store: &dyn Planting, key: &DatabaseKey) {
    let database = create(store, key);
    let name = format!("{NAME_PREFIX}reserved");
    let reserved = StoreError::ReservedRecordName;
    assert_eq!(error(database.put(&name, b"v"), "put"), reserved);
    assert_eq!(
        error(database.put_if_absent(&name, b"v"), "put_if_absent"),
        reserved
    );
    assert_eq!(
        error(database.replace_if(&name, b"v", b"w"), "replace_if"),
        reserved
    );
    let in_transaction = database.transaction(|transaction| transaction.put_if_absent(&name, b"v"));
    assert_eq!(error(in_transaction, "transaction put_if_absent"), reserved);
    let in_transaction =
        database.transaction(|transaction| transaction.replace_if(&name, b"v", b"w"));
    assert_eq!(error(in_transaction, "transaction replace_if"), reserved);
    let planted = ok(raw(store).names_with_prefix(NAME_PREFIX), "names");
    assert_eq!(planted, Vec::<String>::new(), "nothing stored");
    // The positive control: a legal name is written by the same calls.
    ok(database.put("legal", b"v"), "put of a legal name");
    let legal = database.transaction(|transaction| transaction.replace_if("legal", b"v", b"w"));
    assert!(ok(legal, "transaction replace_if of a legal name"));
}

fn old_row_put_back(store: &dyn Planting, key: &DatabaseKey) {
    let database = create(store, key);
    ok(database.put("name", b"one"), "put");
    let old = ok(raw(store).read_row("name"), "raw read");
    ok(database.put("name", b"two"), "put");
    drop(database);
    let Some(old) = old else { panic!("no row") };
    ok(store.plant_row("name", &old), "plant");
    assert_eq!(
        error(reopen(store, key), "reopen"),
        StoreError::RecordSetAuthentication
    );
}

fn removed_row(store: &dyn Planting, key: &DatabaseKey) {
    let database = create(store, key);
    ok(database.put("name", b"one"), "put");
    drop(database);
    ok(store.remove_raw("name"), "remove");
    assert_eq!(
        error(reopen(store, key), "reopen"),
        StoreError::RecordSetAuthentication
    );
}

fn foreign_row(store: &dyn Planting, key: &DatabaseKey) {
    let database = create(store, key);
    ok(database.put("a", b"one"), "put");
    ok(database.put("b", b"two"), "put");
    let Some(other) = ok(raw(store).read_row("b"), "raw read") else {
        panic!("no row")
    };
    ok(store.plant_row("a", &other), "plant");
    assert_eq!(
        error(database.get("a"), "get"),
        StoreError::RecordAuthentication
    );
}

fn older_head(store: &dyn Planting, key: &DatabaseKey) {
    let database = create(store, key);
    let head = ok(raw(store).read_head(), "head");
    ok(database.put("name", b"one"), "put");
    drop(database);
    ok(store.plant_head(&head), "plant");
    assert_eq!(
        error(reopen(store, key), "reopen"),
        StoreError::RecordSetAuthentication
    );
}

/// The calls of [`mismatched_row`], each on the row `m-a`.
type Refused = (&'static str, fn(&Database) -> Result<(), StoreError>);

const ON_A_MISMATCHED_ROW: [Refused; 7] = [
    ("get", |database| database.get("m-a").map(drop)),
    ("put", |database| database.put("m-a", b"new")),
    ("put_if_absent", |database| {
        database.put_if_absent("m-a", b"new").map(drop)
    }),
    ("replace_if", |database| {
        database.replace_if("m-a", b"two", b"new").map(drop)
    }),
    ("delete", |database| database.delete("m-a")),
    ("delete_if_present", |database| {
        database.transaction(|transaction| transaction.delete_if_present("m-a", "m-b").map(drop))
    }),
    ("delete_name_range", |database| {
        database.transaction(|transaction| transaction.delete_name_range("m-a", "m-b").map(drop))
    }),
];

fn mismatched_row(store: &dyn Planting, key: &DatabaseKey) {
    let database = create(store, key);
    ok(database.put("m-a", b"one"), "put");
    ok(database.put("m-b", b"two"), "put");
    let Some(other) = ok(raw(store).read_row("m-b"), "raw read") else {
        panic!("no row")
    };
    ok(store.plant_row("m-a", &other), "plant");
    let snapshot = || {
        let handle = raw(store);
        let row = ok(handle.read_row("m-a"), "raw read")
            .map(|row| (row.seq, row.tag, row.value.to_vec()));
        (row, ok(handle.read_head(), "head"))
    };
    let before = snapshot();
    for (operation, call) in ON_A_MISMATCHED_ROW {
        assert_eq!(
            error(call(&database), operation),
            StoreError::RecordAuthentication,
            "{operation}"
        );
        assert!(snapshot() == before, "{operation} changed the store");
    }
}

fn failed_container(store: &dyn Planting, key: &DatabaseKey) {
    let database = create(store, key);
    ok(database.put("name", b"one"), "put");
    drop(database);
    store.fail_container();
    let failed = StoreError::ContainerAuthentication;
    assert_eq!(error(reopen(store, key), "reopen"), failed);
    match store.handle(Tables::Require) {
        Ok(handle) => assert_eq!(error(handle.read_row("name"), "read"), failed),
        Err(refused) => assert_eq!(refused, failed),
    }
}
