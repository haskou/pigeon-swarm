// SPDX-License-Identifier: AGPL-3.0-only
//! The thirteen operations of the backend (ADR 0028 section 2.1) on a keyed
//! file: what each returns and changes, the rows and heads it refuses, the
//! query plans of the range statements, and the one `cipher_status` check of
//! `checked.rs` after every statement (rule 2, layer 1).

use std::path::PathBuf;
use std::time::Duration;

use super::super::*;
use crate::test_fixture::Profile;
use crate::test_hooks::failed_copy_for_a_test;

/// A row with sequence number `seq`, a tag of `tag_byte` and `value`.
fn row(seq: u64, tag_byte: u8, value: &[u8]) -> RawRow {
    RawRow {
        seq,
        tag: [tag_byte; TAG_LEN],
        value: Zeroizing::new(value.to_vec()),
    }
}

/// `(seq, tag, value)` of a row, for comparing.
fn parts(row: &RawRow) -> (u64, [u8; TAG_LEN], Vec<u8>) {
    (row.seq, row.tag, row.value.to_vec())
}

/// A connected profile with the rows `names`, each with the value of its name.
fn with_rows(names: &[&str]) -> (Profile, SqlCipherBackend) {
    let profile = Profile::new("operations unit test password");
    let backend = profile.connect();
    for (index, name) in names.iter().enumerate() {
        let seq = u64::try_from(index).expect("small") + 1;
        assert!(
            backend
                .write_row(name, &row(seq, 1, name.as_bytes()))
                .is_ok(),
            "{name}"
        );
    }
    (profile, backend)
}

/// Runs `statement` on the keyed connection, below the backend.
fn plant(backend: &SqlCipherBackend, statement: &str) {
    backend
        .below_the_check()
        .execute_batch(statement)
        .expect("planted statement");
}

#[test]
fn a_written_row_reads_back_and_a_missing_row_reads_as_none() {
    let (_profile, backend) = with_rows(&[]);
    assert!(backend.write_row("name", &row(7, 3, b"value")).is_ok());
    let read = backend.read_row("name").ok().flatten().expect("the row");
    assert_eq!(parts(&read), (7, [3; TAG_LEN], b"value".to_vec()));
    assert!(backend.read_row("other").expect("read").is_none());
}

#[test]
fn a_write_replaces_the_row_of_that_name() {
    let (_profile, backend) = with_rows(&["name"]);
    assert!(backend.write_row("name", &row(9, 4, b"newer")).is_ok());
    let read = backend.read_row("name").ok().flatten().expect("the row");
    assert_eq!(parts(&read), (9, [4; TAG_LEN], b"newer".to_vec()));
    assert_eq!(
        backend.names_with_prefix("").ok(),
        Some(vec!["name".to_owned()])
    );
}

/// A sequence number above `i64::MAX` cannot come from a genuine write, and
/// `SQLite` cannot store it: the write is refused and stores nothing.
#[test]
fn a_sequence_number_above_the_largest_integer_is_refused() {
    let (_profile, backend) = with_rows(&[]);
    let too_large = u64::try_from(i64::MAX).expect("positive") + 1;
    assert_eq!(
        backend.write_row("name", &row(too_large, 1, b"v")).err(),
        Some(BackendError::SetNotRepresentable)
    );
    assert!(
        backend
            .write_row("name", &row(too_large - 1, 1, b"v"))
            .is_ok()
    );
}

/// A stored row the backend cannot represent: a negative sequence number or a
/// tag of 31 bytes is [`BackendError::RowNotRepresentable`] for a read and a
/// range read alike.
#[test]
fn a_stored_row_with_a_negative_sequence_number_or_a_short_tag_is_refused() {
    for (label, statement) in [
        (
            "a negative sequence number",
            "UPDATE records SET seq = -1 WHERE name = 'b'",
        ),
        (
            "a short tag",
            "UPDATE records SET tag = substr(tag, 1, 31) WHERE name = 'b'",
        ),
    ] {
        let (_profile, backend) = with_rows(&["a", "b"]);
        plant(
            &backend,
            &format!("PRAGMA ignore_check_constraints = ON; {statement};"),
        );
        assert_eq!(
            backend.read_row("b").err(),
            Some(BackendError::RowNotRepresentable),
            "{label}"
        );
        assert_eq!(
            backend.rows_in_range("a", "c").err(),
            Some(BackendError::RowNotRepresentable),
            "{label}"
        );
        assert!(backend.read_row("a").is_ok(), "{label}: the other row");
    }
}

/// A range holds its first name and not its end, in byte order of the name.
#[test]
fn a_range_read_holds_its_first_name_and_not_its_end_in_byte_order() {
    let (_profile, backend) = with_rows(&["a.9", "a-", "a.", "a/", "a.1", "b"]);
    let rows = backend.rows_in_range("a.", "a/").expect("range");
    let names: Vec<&str> = rows.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(names, ["a.", "a.1", "a.9"]);
    let (_, first) = &rows[0];
    assert_eq!(parts(first), (3, [1; TAG_LEN], b"a.".to_vec()));
    assert!(backend.rows_in_range("a/", "a.").expect("empty").is_empty());
}

#[test]
fn the_names_with_a_prefix_are_those_names_only_in_byte_order() {
    let (_profile, backend) = with_rows(&["ab", "a", "abc", "b", "ab\u{10FFFF}", "aa"]);
    assert_eq!(
        backend.names_with_prefix("ab").ok(),
        Some(vec![
            "ab".to_owned(),
            "abc".to_owned(),
            "ab\u{10FFFF}".to_owned()
        ])
    );
    assert_eq!(backend.names_with_prefix("c").ok(), Some(Vec::new()));
}

/// The sum of a range counts the stored length of each value in it, from its
/// first name on and up to its end, which it does not count.
#[test]
fn the_sum_of_a_range_counts_its_value_lengths_and_not_its_end() {
    let (_profile, backend) = with_rows(&[]);
    for (name, length) in [
        ("a", 1_usize),
        ("b.1", 10),
        ("b.2", 100),
        ("b/", 1000),
        ("c", 5),
    ] {
        assert!(
            backend
                .write_row(name, &row(1, 1, &vec![0; length]))
                .is_ok()
        );
    }
    assert_eq!(backend.sum_value_lengths("b.", "b/").ok(), Some(110));
    assert_eq!(backend.sum_value_lengths("a", "c").ok(), Some(1111));
    assert_eq!(backend.sum_value_lengths("d", "e").ok(), Some(0));
}

#[test]
fn a_removal_says_whether_the_row_was_there() {
    let (_profile, backend) = with_rows(&["name", "other"]);
    assert_eq!(backend.remove_row("name").ok(), Some(true));
    assert_eq!(backend.remove_row("name").ok(), Some(false));
    assert_eq!(
        backend.names_with_prefix("").ok(),
        Some(vec!["other".to_owned()])
    );
}

#[test]
fn a_range_removal_removes_its_rows_only_and_counts_them() {
    let (_profile, backend) = with_rows(&["a-", "a.", "a.1", "a.9", "a/", "a/1"]);
    assert_eq!(backend.remove_range("a.", "a/").ok(), Some(3));
    assert_eq!(
        backend.names_with_prefix("").ok(),
        Some(["a-", "a/", "a/1"].map(str::to_owned).to_vec())
    );
    assert_eq!(backend.remove_range("a.", "a/").ok(), Some(0));
}

#[test]
fn a_written_head_reads_back() {
    let (_profile, backend) = with_rows(&[]);
    let head = RawHead {
        writes: 42,
        sum: [9; TAG_LEN],
    };
    assert!(backend.write_head(&head).is_ok());
    assert!(backend.read_head().ok() == Some(head));
}

/// A counter above `i64::MAX` is refused, and the head stays as it was.
#[test]
fn a_head_counter_above_the_largest_integer_is_refused() {
    let (_profile, backend) = with_rows(&[]);
    let too_large = RawHead {
        writes: u64::try_from(i64::MAX).expect("positive") + 1,
        sum: [9; TAG_LEN],
    };
    assert_eq!(
        backend.write_head(&too_large).err(),
        Some(BackendError::SetNotRepresentable)
    );
    assert!(backend.read_head().ok() == Some(RawHead::EMPTY));
}

/// A store without its head row: the read and the write of the head are
/// refused, a write never makes the row.
#[test]
fn a_store_without_its_head_row_refuses_its_read_and_its_write() {
    let (_profile, backend) = with_rows(&[]);
    plant(&backend, "DELETE FROM record_set;");
    assert_eq!(
        backend.read_head().err(),
        Some(BackendError::SetNotRepresentable)
    );
    assert_eq!(
        backend.write_head(&RawHead::EMPTY).err(),
        Some(BackendError::SetNotRepresentable)
    );
}

/// A head the backend cannot represent: a negative counter or a sum of 31
/// bytes, for the read of the head and the scan alike.
#[test]
fn a_stored_head_with_a_negative_counter_or_a_short_sum_is_refused() {
    for (label, statement) in [
        ("a negative counter", "UPDATE record_set SET writes = -1"),
        (
            "a short sum",
            "UPDATE record_set SET sum = substr(sum, 1, 31)",
        ),
    ] {
        let (_profile, backend) = with_rows(&["a"]);
        plant(
            &backend,
            &format!("PRAGMA ignore_check_constraints = ON; {statement};"),
        );
        assert_eq!(
            backend.read_head().err(),
            Some(BackendError::SetNotRepresentable),
            "{label}"
        );
        assert_eq!(
            backend.scan_set().err(),
            Some(BackendError::SetNotRepresentable),
            "{label}"
        );
    }
}

/// The scan reads the head and the name and tag of every row, in byte order
/// of the name.
#[test]
fn the_scan_reads_the_head_and_every_name_and_tag_in_byte_order() {
    let (_profile, backend) = with_rows(&[]);
    for (name, tag_byte) in [("b", 2), ("a", 1), ("ab", 3)] {
        assert!(backend.write_row(name, &row(1, tag_byte, b"v")).is_ok());
    }
    let head = RawHead {
        writes: 3,
        sum: [5; TAG_LEN],
    };
    assert!(backend.write_head(&head).is_ok());
    let scan = backend.scan_set().expect("scan");
    assert!(scan.head == head);
    assert_eq!(
        scan.rows,
        [
            (b"a".to_vec(), [1; TAG_LEN]),
            (b"ab".to_vec(), [3; TAG_LEN]),
            (b"b".to_vec(), [2; TAG_LEN])
        ]
    );
}

#[test]
fn a_stored_tag_of_another_width_fails_the_scan() {
    let (_profile, backend) = with_rows(&["a", "b"]);
    plant(
        &backend,
        "PRAGMA ignore_check_constraints = ON; \
         UPDATE records SET tag = substr(tag, 1, 31) WHERE name = 'b';",
    );
    assert_eq!(
        backend.scan_set().err(),
        Some(BackendError::SetNotRepresentable)
    );
}

#[test]
fn a_committed_transaction_keeps_its_writes_and_a_rolled_back_one_drops_them() {
    let (profile, backend) = with_rows(&[]);
    assert!(backend.begin().is_ok());
    assert!(backend.write_row("kept", &row(1, 1, b"v")).is_ok());
    assert!(backend.commit().is_ok());
    assert!(backend.begin().is_ok());
    assert!(backend.write_row("dropped", &row(2, 1, b"v")).is_ok());
    assert_eq!(
        backend.names_with_prefix("").ok(),
        Some(vec!["dropped".to_owned(), "kept".to_owned()]),
        "a read inside the transaction sees its write"
    );
    assert!(backend.rollback().is_ok());
    assert_eq!(
        backend.names_with_prefix("").ok(),
        Some(vec!["kept".to_owned()])
    );
    assert_eq!(
        profile.connect().names_with_prefix("").ok(),
        Some(vec!["kept".to_owned()]),
        "another connection sees the commit"
    );
}

/// Outside a transaction a rollback does nothing and fails nothing; a second
/// `begin` before the end of the first fails.
#[test]
fn a_rollback_outside_a_transaction_does_nothing_and_a_second_begin_fails() {
    let (_profile, backend) = with_rows(&["kept"]);
    assert!(backend.rollback().is_ok());
    assert_eq!(
        backend.names_with_prefix("").ok(),
        Some(vec!["kept".to_owned()])
    );
    assert!(backend.begin().is_ok());
    assert!(matches!(
        backend.begin().err(),
        Some(BackendError::Fault(Some(_)))
    ));
    assert!(backend.rollback().is_ok());
}

/// `begin` takes the write lock at once: a second connection cannot begin
/// while the first holds it, and can once the first commits.
#[test]
fn a_begin_takes_the_write_lock_at_once() {
    let (profile, first) = with_rows(&[]);
    let second = profile.connect();
    second
        .below_the_check()
        .busy_timeout(Duration::from_millis(50))
        .expect("busy timeout");
    assert!(first.begin().is_ok());
    assert_eq!(
        second.begin().err(),
        Some(BackendError::Fault(Some(ffi::SQLITE_BUSY)))
    );
    assert!(first.commit().is_ok());
    assert!(second.begin().is_ok());
    assert!(second.commit().is_ok());
}

/// The walk of a range (ADR 0021 section 2.6.2): one search on the primary key
/// from the lower bound, rows in key order with no sort, and the end of the
/// range checked in code on the name. The statement reads each name and the
/// stored length of its value (`length()` of a blob reads no content), and its
/// program holds no comparison of a whole row with a bound (`IdxGE`, `IdxGT`,
/// `IdxLE`, `IdxLT`): the records table keeps no rowid, so such a comparison
/// loads the whole row of a large value, overflow pages included.
#[test]
fn the_walk_of_a_range_reads_names_and_value_lengths_from_one_search_and_compares_no_row() {
    let connection = LimitedConnection::open_in_memory().ok().expect("in-memory");
    let connection = connection.connection();
    connection.execute_batch(SCHEMA).expect("schema");
    let statement = connection.prepare(NAMES_FROM).expect("prepare");
    assert_eq!(
        statement.column_names().collect::<Vec<_>>(),
        ["name", "length(value)"],
        "the walk reads the name and the length of the value"
    );
    drop(statement);
    let plan: Vec<String> = connection
        .prepare(&format!("EXPLAIN QUERY PLAN {NAMES_FROM}"))
        .expect("plan")
        .query_map(["a"], |row| row.get::<_, String>(3))
        .expect("plan rows")
        .collect::<Result<_, _>>()
        .expect("plan rows");
    assert_eq!(
        plan,
        ["SEARCH records USING PRIMARY KEY (name>?)"],
        "one search on the primary key, no scan, no temporary b-tree"
    );
    let opcodes: Vec<String> = connection
        .prepare(&format!("EXPLAIN {NAMES_FROM}"))
        .expect("program")
        .query_map(["a"], |row| row.get::<_, String>(1))
        .expect("program rows")
        .collect::<Result<_, _>>()
        .expect("program rows");
    assert!(
        opcodes.iter().any(|opcode| opcode == "SeekGE"),
        "{opcodes:?}"
    );
    for compare in ["IdxGE", "IdxGT", "IdxLE", "IdxLT"] {
        assert!(
            !opcodes.iter().any(|opcode| opcode == compare),
            "{compare} in {opcodes:?}"
        );
    }
}

/// The range read and the range removal walk the primary key between both
/// bounds: no scan of the table.
#[test]
fn the_range_statements_walk_the_primary_key_between_both_bounds() {
    let connection = LimitedConnection::open_in_memory().ok().expect("in-memory");
    let connection = connection.connection();
    connection.execute_batch(SCHEMA).expect("schema");
    for statement in [READ_RANGE, DELETE_NAME_RANGE] {
        let plan: String = connection
            .query_row(
                &format!("EXPLAIN QUERY PLAN {statement}"),
                ["a", "b"],
                |row| row.get(3),
            )
            .expect("plan");
        assert!(
            plan.contains("SEARCH records USING PRIMARY KEY (name>? AND name<?)"),
            "{statement}: {plan}"
        );
    }
}

/// A file whose root page of `records` fails its HMAC (a copy beside the
/// profile), and the key that opens it.
struct FailedPage {
    profile: Profile,
    path: PathBuf,
}

impl FailedPage {
    /// A profile with rows over several pages and its failed copy.
    fn new() -> Self {
        let profile = Profile::new("failed page unit test password");
        let backend = profile.connect();
        for index in 0..12_u8 {
            let value = vec![index; if index < 8 { 1000 } else { 5000 }];
            let name = format!("row-{index:02}");
            assert!(
                backend
                    .write_row(&name, &row(u64::from(index) + 1, index, &value))
                    .is_ok()
            );
        }
        drop(backend);
        Self {
            path: failed_copy_for_a_test(&profile.path, &profile.key, |failed, bytes| {
                pigeon_test_support::files::write(failed, bytes)
            })
            .expect("the failed copy"),
            profile,
        }
    }

    /// A connected backend on the copy whose connection has read the failed
    /// page below the check, so its `cipher_status` is `0` from then on;
    /// `in_transaction` opens a write transaction on it first.
    fn poisoned(&self, in_transaction: bool) -> SqlCipherBackend {
        let backend = SqlCipherBackend::connect(&self.path, &self.profile.key, Tables::Require)
            .expect("connect");
        let connection = backend.below_the_check();
        if in_transaction {
            connection.execute_batch("BEGIN IMMEDIATE").expect("begin");
        }
        let _answer = connection.query_row("SELECT count(*) FROM records", [], |row| {
            row.get::<_, i64>(0)
        });
        assert_eq!(
            read_pragma(connection, "cipher_status").ok().as_deref(),
            Some("0"),
            "the failed page was read"
        );
        backend
    }
}

/// One call of the backend, with whether it needs an open transaction; `Ok`
/// carries nothing, so a value it returned is never compared.
type Operation = (
    &'static str,
    bool,
    fn(&SqlCipherBackend) -> Result<(), BackendError>,
);

/// The thirteen operations and the pragma read of the tests, each through the
/// one check of `checked.rs`.
const OPERATIONS: [Operation; 14] = [
    ("read_row", false, |backend| {
        backend.read_row("row-00").map(drop)
    }),
    ("rows_in_range", false, |backend| {
        backend.rows_in_range("row-", "row.").map(drop)
    }),
    ("names_with_prefix", false, |backend| {
        backend.names_with_prefix("row-").map(drop)
    }),
    ("sum_value_lengths", false, |backend| {
        backend.sum_value_lengths("row-", "row.").map(drop)
    }),
    ("scan_set", false, |backend| backend.scan_set().map(drop)),
    ("read_head", false, |backend| backend.read_head().map(drop)),
    ("write_row", false, |backend| {
        backend.write_row("row-new", &row(1, 7, &[1]))
    }),
    ("remove_row", false, |backend| {
        backend.remove_row("row-00").map(drop)
    }),
    ("remove_range", false, |backend| {
        backend.remove_range("row-", "row.").map(drop)
    }),
    ("write_head", false, |backend| {
        backend.write_head(&RawHead::EMPTY)
    }),
    ("begin", false, SqlCipherBackend::begin),
    ("commit", true, SqlCipherBackend::commit),
    ("rollback", true, SqlCipherBackend::rollback),
    ("pragma", false, |backend| {
        backend.pragma_for_a_test("cipher_provider").map(drop)
    }),
];

/// The negative control of the one check (ADR 0028 section 2.1, rule 2, layer
/// 1): on a connection that read a page whose HMAC failed, every operation
/// returns [`BackendError::ContainerAuthentication`] and no value, including
/// those whose own statement reads no failed page (the head, a commit). A
/// check removed from `Checked::run` lets them pass.
#[test]
fn every_operation_on_a_connection_that_read_a_failed_page_is_container_authentication() {
    let failed = FailedPage::new();
    for (name, in_transaction, operation) in OPERATIONS {
        let backend = failed.poisoned(in_transaction);
        assert_eq!(
            operation(&backend),
            Err(BackendError::ContainerAuthentication),
            "{name}"
        );
    }
}

/// The positive twin: the same operations on a connection to the file before
/// the flip all succeed, so the refusals above come from the failed page.
#[test]
fn every_operation_on_a_connection_with_no_failed_page_succeeds() {
    let failed = FailedPage::new();
    for (name, in_transaction, operation) in OPERATIONS {
        let backend = failed.profile.connect();
        if in_transaction {
            assert!(backend.begin().is_ok());
        }
        assert_eq!(operation(&backend), Ok(()), "{name}");
        // Ends the transaction `begin` opened; outside one it does nothing.
        assert!(backend.rollback().is_ok());
    }
}

/// A connect to the failed copy still succeeds (it reads page 1 only); the
/// first read of the failed page through an operation is refused.
#[test]
fn a_read_of_a_failed_page_through_an_operation_is_container_authentication() {
    let failed = FailedPage::new();
    let backend = SqlCipherBackend::connect(&failed.path, &failed.profile.key, Tables::Require)
        .expect("connect");
    assert_eq!(
        backend.read_row("row-00").err(),
        Some(BackendError::ContainerAuthentication)
    );
}
