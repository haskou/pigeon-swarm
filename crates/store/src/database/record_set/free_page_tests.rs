// SPDX-License-Identifier: AGPL-3.0-only
//! The open check refuses a file whose free pages are not those of its rows
//! (ADR 0002 section 2.12, rule 3).
//!
//! A freelist trunk page lists free pages, and the header of page 1 holds the
//! first trunk and the count of free pages. A trunk page of an older copy put
//! back at its own place (its HMAC passes) still lists a page that a later
//! commit took into `records`: the rows, their sum and their order are those
//! of the current state, so the row checks accept the file, and the next write
//! that needs a page takes that live leaf from the stale list and overwrites
//! it. As in `order_tests`, the attack runs on a plain `SQLite` file, whose
//! pages can be put back without a key: its rows and head are copied from a
//! keyed profile after each change, so their tags and the head are genuine.

use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::PathBuf;

use pigeon_crypto::local_protection::record_tag::RecordKeys;
use pigeon_platform::key_files::create_new_private;
use rusqlite::params;

use super::super::Database;
use super::order_tests::{lookup, open_plain};
use super::{SCHEMA, check_rows, verify};
use crate::error::StoreError;
use crate::test_fixture::real_keys;

/// Rows of the first state: several leaf pages, so a deletion frees some.
const ROWS: usize = 200;
/// The length of a value: about 16 rows per leaf page of 4096 bytes.
const VALUE_LENGTH: usize = 200;
/// The rows deleted from the middle: they free leaf pages onto the freelist.
const DELETED: std::ops::Range<usize> = 40..160;
/// The rows added afterwards: they take some of the free pages, not all.
const ADDED: usize = 24;
/// The page size of the plain file.
const PAGE_SIZE: usize = 4096;
/// Header fields of page 1, `SQLite` file format section 1.3: the page number
/// of the first freelist trunk page and the number of free pages.
const FIRST_TRUNK: usize = 32;
const FREE_PAGES: usize = 36;

/// `(seq, tag, value)` of a stored row.
type RawRow = (i64, Vec<u8>, Vec<u8>);

/// A keyed profile and a plain file that holds the same rows and head.
struct Mirror {
    directory: tempfile::TempDir,
    profile: Database,
    plain: PathBuf,
    keys: RecordKeys,
}

fn mirror() -> Mirror {
    let directory = tempfile::tempdir().expect("tempdir");
    let (_, key, _) = real_keys("record set free page unit test password");
    let profile = Database::create(&directory.path().join("profile.db"), &key).expect("create");
    let plain = directory.path().join("plain.db");
    drop(create_new_private(&plain).expect("the empty file"));
    open_plain(&plain).execute_batch(SCHEMA).expect("schema");
    Mirror {
        directory,
        profile,
        plain,
        keys: key.record_keys().expect("record keys"),
    }
}

fn rows_of(database: &rusqlite::Connection) -> BTreeMap<String, RawRow> {
    let mut statement = database
        .prepare("SELECT name, seq, tag, value FROM records")
        .expect("prepare");
    statement
        .query_map([], |row| {
            Ok((row.get(0)?, (row.get(1)?, row.get(2)?, row.get(3)?)))
        })
        .expect("rows")
        .collect::<Result<_, _>>()
        .expect("rows")
}

impl Mirror {
    /// Runs `change` on the keyed profile, then makes the plain file hold the
    /// same rows and head in one transaction: a row the profile no longer has
    /// is deleted, a new or changed row is written with its sequence number
    /// and tag, and the head is copied.
    fn apply(&self, change: impl FnOnce(&Database)) {
        change(&self.profile);
        let wanted = rows_of(&self.profile.connection);
        let head: (i64, Vec<u8>) = self
            .profile
            .connection
            .query_row("SELECT writes, sum FROM record_set", [], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })
            .expect("head");
        let mut plain = open_plain(&self.plain);
        let have = rows_of(&plain);
        let transaction = plain.transaction().expect("begin");
        for name in have.keys().filter(|name| !wanted.contains_key(*name)) {
            transaction
                .execute("DELETE FROM records WHERE name = ?1", [name])
                .expect("delete");
        }
        for (name, row) in wanted
            .iter()
            .filter(|(name, row)| have.get(*name) != Some(row))
        {
            transaction
                .execute(
                    "INSERT INTO records (name, seq, tag, value) VALUES (?1, ?2, ?3, ?4) \
                     ON CONFLICT(name) DO UPDATE SET seq = excluded.seq, tag = excluded.tag, \
                     value = excluded.value",
                    params![name, row.0, row.1, row.2],
                )
                .expect("write");
        }
        transaction
            .execute(
                "UPDATE record_set SET writes = ?1, sum = ?2",
                params![head.0, head.1],
            )
            .expect("head");
        transaction.commit().expect("commit");
    }

    fn bytes(&self) -> Vec<u8> {
        std::fs::read(&self.plain).expect("read the file")
    }

    /// `bytes` written to the new file `name` beside the plain file.
    fn write(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let path = self.directory.path().join(name);
        create_new_private(&path)
            .and_then(|mut file| file.write_all(bytes))
            .expect("write the file");
        path
    }
}

fn header_number(bytes: &[u8], offset: usize) -> usize {
    let field: [u8; 4] = bytes[offset..offset + 4].try_into().expect("4 bytes");
    usize::try_from(u32::from_be_bytes(field)).expect("usize")
}

fn page(bytes: &[u8], number: usize) -> &[u8] {
    &bytes[(number - 1) * PAGE_SIZE..number * PAGE_SIZE]
}

/// `newer` with its page `number` taken from `older`.
fn put_back(newer: &[u8], older: &[u8], number: usize) -> Vec<u8> {
    let mut spliced = newer.to_vec();
    spliced[(number - 1) * PAGE_SIZE..number * PAGE_SIZE].copy_from_slice(page(older, number));
    spliced
}

fn row_name(prefix: &str, index: usize) -> String {
    format!("{prefix}-{index:03}")
}

/// The older state has free pages on a trunk; the newer took some of them into
/// `records` and rewrote the trunk at the same page. With the older trunk page
/// put back, or the older page 1 whose header counts the older free pages,
/// the row checks still accept the file; with the older trunk, the next
/// writes that need pages take a live leaf from the stale list, and rows of
/// the current state disappear. The open check refuses both files, as their
/// free list differs from the current file (an older page 1 that agrees with
/// it would change nothing); the newer file opens.
#[test]
fn an_older_freelist_trunk_or_header_put_back_is_refused_at_the_open() {
    let mirror = mirror();
    mirror.apply(|profile| {
        profile
            .transaction(|transaction| {
                (0..ROWS).try_for_each(|index| {
                    transaction
                        .put_if_absent(&row_name("row", index), &[0x5a; VALUE_LENGTH])
                        .map(drop)
                })
            })
            .expect("rows");
    });
    mirror.apply(|profile| {
        profile
            .transaction(|transaction| {
                DELETED
                    .clone()
                    .try_for_each(|index| transaction.delete(&row_name("row", index)).map(drop))
            })
            .expect("deletes");
    });
    let older = mirror.bytes();
    mirror.apply(|profile| {
        profile
            .transaction(|transaction| {
                (0..ADDED).try_for_each(|index| {
                    transaction
                        .put_if_absent(&row_name("new", index), &[0x6b; VALUE_LENGTH])
                        .map(drop)
                })
            })
            .expect("new rows");
    });
    let newer = mirror.bytes();

    let trunk = header_number(&older, FIRST_TRUNK);
    let (older_free, newer_free) = (
        header_number(&older, FREE_PAGES),
        header_number(&newer, FREE_PAGES),
    );
    assert_ne!(trunk, 0, "the older state has a freelist");
    assert_eq!(
        header_number(&newer, FIRST_TRUNK),
        trunk,
        "the same trunk page"
    );
    assert!(
        0 < newer_free && newer_free < older_free,
        "the newer state took some free pages: {older_free} -> {newer_free}"
    );
    assert_ne!(
        page(&older, trunk),
        page(&newer, trunk),
        "the trunk was rewritten"
    );

    let current = open_plain(&mirror.plain);
    assert_eq!(verify(&current, &mirror.keys), Ok(()), "the newer file");
    let names: Vec<String> = rows_of(&current).into_keys().collect();
    drop(current);

    for (what, number) in [("the older trunk page", trunk), ("the older page 1", 1)] {
        let spliced =
            open_plain(&mirror.write(&format!("{number}.db"), &put_back(&newer, &older, number)));
        assert_eq!(
            check_rows(&spliced, &mirror.keys),
            Ok(()),
            "{what}: the rows, their sum and their order are current"
        );
        assert_eq!(
            verify(&spliced, &mirror.keys),
            Err(StoreError::RecordSetAuthentication),
            "{what}: the open check refuses the file"
        );
    }

    // Without the refusal, the next writes that need pages take a live leaf
    // from the older trunk page.
    let written = open_plain(&mirror.write("written.db", &put_back(&newer, &older, trunk)));
    for index in 0..ADDED {
        written
            .execute(
                "INSERT INTO records (name, seq, tag, value) VALUES (?1, 1, zeroblob(32), ?2)",
                params![row_name("zzz", index), vec![0x7c_u8; VALUE_LENGTH]],
            )
            .expect("a write that allocates pages");
    }
    let lost = names
        .iter()
        .filter(|name| lookup(&written, name).is_none())
        .count();
    assert!(lost > 0, "the writes overwrote a live leaf");
}
