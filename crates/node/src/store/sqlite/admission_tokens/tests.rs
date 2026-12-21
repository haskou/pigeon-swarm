// SPDX-License-Identifier: AGPL-3.0-only
//! The token statements of the registry file and the owner's handle on it.

use std::num::NonZeroU64;

use rusqlite::Connection;

use super::{super::tests::sqlite, *};
use crate::registry::tests::{HOUR_MS, NOW_MS, new_token};

fn limit(most: u64) -> NonZeroU64 {
    NonZeroU64::new(most).unwrap()
}

/// A registry file a node made, and the owner's handle on it.
fn file() -> (tempfile::TempDir, std::path::PathBuf, AdmissionTokenFile) {
    let (dir, store) = sqlite();
    drop(store);
    let path = dir.path().join("mailboxes.db");
    let handle = AdmissionTokenFile::open(&path).unwrap();
    (dir, path, handle)
}

fn hash_with_prefix(first: u8, last: u8) -> AdmissionTokenHash {
    let mut bytes = [0xAB; 32];
    bytes[0] = first;
    bytes[31] = last;
    AdmissionTokenHash::from_stored(&bytes).unwrap()
}

fn insert_raw(path: &std::path::Path, hash: &AdmissionTokenHash, expires_at_ms: i64) {
    Connection::open(path)
        .unwrap()
        .execute(
            "INSERT INTO admission_tokens (hash, expires_at_ms) VALUES (?1, ?2)",
            params![hash.as_bytes().as_slice(), expires_at_ms],
        )
        .unwrap();
}

#[test]
fn the_read_statement_admits_a_token_only_while_its_expiry_is_above_the_time() {
    let (_dir, path, mut handle) = file();
    let token = new_token().hash();
    handle
        .issue(&token, NOW_MS + HOUR_MS, NOW_MS, limit(5))
        .unwrap();
    let conn = Connection::open(&path).unwrap();
    assert!(is_live(&conn, &token, NOW_MS).unwrap());
    assert!(is_live(&conn, &token, NOW_MS + HOUR_MS - 1).unwrap());
    assert!(!is_live(&conn, &token, NOW_MS + HOUR_MS).unwrap());
    assert!(!is_live(&conn, &token, u64::MAX).unwrap());
    assert!(!is_live(&conn, &new_token().hash(), NOW_MS).unwrap());
}

#[test]
fn the_spend_statement_removes_one_unexpired_row_and_never_an_expired_one() {
    let (_dir, path, mut handle) = file();
    let (live, expired) = (new_token().hash(), new_token().hash());
    handle
        .issue(&live, NOW_MS + HOUR_MS, NOW_MS, limit(5))
        .unwrap();
    insert_raw(&path, &expired, i64::try_from(NOW_MS).unwrap());
    let mut conn = Connection::open(&path).unwrap();
    let tx = conn.transaction().unwrap();
    assert!(!spend(&tx, &expired, NOW_MS).unwrap(), "expired");
    assert!(!spend(&tx, &new_token().hash(), NOW_MS).unwrap(), "unknown");
    assert!(spend(&tx, &live, NOW_MS).unwrap(), "live");
    assert!(!spend(&tx, &live, NOW_MS).unwrap(), "spent");
    tx.commit().unwrap();
    let left: i64 = conn
        .query_row("SELECT COUNT(*) FROM admission_tokens", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(
        left, 1,
        "the expired row stays until the next issue drops it"
    );
}

#[test]
fn the_file_holds_the_hash_and_never_the_token() {
    let (_dir, path, mut handle) = file();
    let token = new_token();
    let hash = token.hash();
    handle
        .issue(&hash, NOW_MS + HOUR_MS, NOW_MS, limit(5))
        .unwrap();
    drop(handle);
    let bytes = std::fs::read(&path).unwrap();
    let contains = |needle: &[u8]| bytes.windows(needle.len()).any(|window| window == needle);
    assert!(contains(hash.as_bytes()));
    assert!(!contains(token.to_wire().as_wire_bytes()));
    assert!(!contains(token.to_printed().as_bytes()));
}

#[test]
fn issue_refuses_above_max_mailboxes_unspent_tokens() {
    let (_dir, _path, mut handle) = file();
    for _ in 0..3 {
        handle
            .issue(&new_token().hash(), NOW_MS + HOUR_MS, NOW_MS, limit(3))
            .unwrap();
    }
    assert!(matches!(
        handle.issue(&new_token().hash(), NOW_MS + HOUR_MS, NOW_MS, limit(3)),
        Err(IssueError::TooManyTokens)
    ));
    assert_eq!(handle.list(NOW_MS).unwrap().len(), 3);
}

/// ADR 0013 row 45 with a stuck generator: a second `issue` of one hash is
/// refused by the primary key of the table, not written over the first row,
/// so the first expiry stays and no second row exists.
#[test]
fn a_repeated_token_hash_is_refused_by_the_primary_key_and_not_overwritten() {
    let (_dir, path, mut handle) = file();
    let hash = hash_with_prefix(1, 2);
    handle
        .issue(&hash, NOW_MS + HOUR_MS, NOW_MS, limit(5))
        .unwrap();

    let refused = handle.issue(&hash, NOW_MS + 2 * HOUR_MS, NOW_MS, limit(5));

    assert!(matches!(refused, Err(IssueError::Store(_))), "{refused:?}");
    let listed = handle.list(NOW_MS).unwrap();
    assert_eq!(listed.len(), 1, "no second row");
    assert_eq!(listed[0].expires_at_ms, NOW_MS + HOUR_MS, "not overwritten");
    let conn = Connection::open(&path).unwrap();
    assert!(is_live(&conn, &hash, NOW_MS + HOUR_MS - 1).unwrap());
    assert!(!is_live(&conn, &hash, NOW_MS + HOUR_MS).unwrap());
}

#[test]
fn an_expired_token_does_not_count_against_the_bound_and_is_dropped_by_the_next_issue() {
    let (_dir, path, mut handle) = file();
    handle
        .issue(&new_token().hash(), NOW_MS + HOUR_MS, NOW_MS, limit(2))
        .unwrap();
    handle
        .issue(&new_token().hash(), NOW_MS + 5 * HOUR_MS, NOW_MS, limit(2))
        .unwrap();
    assert!(matches!(
        handle.issue(&new_token().hash(), NOW_MS + 9 * HOUR_MS, NOW_MS, limit(2)),
        Err(IssueError::TooManyTokens)
    ));
    // Two hours later the first one has expired: its place is free again.
    let later = NOW_MS + 2 * HOUR_MS;
    handle
        .issue(&new_token().hash(), later + HOUR_MS, later, limit(2))
        .unwrap();
    let rows: i64 = Connection::open(&path)
        .unwrap()
        .query_row("SELECT COUNT(*) FROM admission_tokens", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(rows, 2, "the expired row is gone from the file");
}

#[test]
fn a_refused_issue_changes_nothing() {
    let (_dir, path, mut handle) = file();
    let old = new_token().hash();
    handle
        .issue(&old, NOW_MS + HOUR_MS, NOW_MS, limit(1))
        .unwrap();
    // The bound refuses even though the expired row would have been dropped:
    // time is before it, so nothing was dropped.
    assert!(
        handle
            .issue(&new_token().hash(), NOW_MS + HOUR_MS, NOW_MS, limit(1))
            .is_err()
    );
    let conn = Connection::open(&path).unwrap();
    assert!(is_live(&conn, &old, NOW_MS).unwrap());
}

#[test]
fn list_shows_the_unexpired_tokens_by_id_soonest_first_and_never_a_token() {
    let (_dir, _path, mut handle) = file();
    let (late, soon, gone) = (new_token().hash(), new_token().hash(), new_token().hash());
    handle
        .issue(&late, NOW_MS + 3 * HOUR_MS, NOW_MS, limit(5))
        .unwrap();
    handle
        .issue(&soon, NOW_MS + HOUR_MS, NOW_MS, limit(5))
        .unwrap();
    handle
        .issue(&gone, NOW_MS + 2 * HOUR_MS, NOW_MS, limit(5))
        .unwrap();
    let listed = handle.list(NOW_MS + 2 * HOUR_MS).unwrap();
    assert_eq!(
        listed,
        [TokenEntry {
            id: TokenId::of(&late),
            expires_at_ms: NOW_MS + 3 * HOUR_MS
        }]
    );
    let all = handle.list(NOW_MS).unwrap();
    assert_eq!(
        all.iter().map(|entry| entry.id).collect::<Vec<_>>(),
        [TokenId::of(&soon), TokenId::of(&gone), TokenId::of(&late)]
    );
}

#[test]
fn revoke_removes_the_one_token_with_the_id() {
    let (_dir, path, mut handle) = file();
    let (kept, revoked) = (new_token().hash(), new_token().hash());
    handle
        .issue(&kept, NOW_MS + HOUR_MS, NOW_MS, limit(5))
        .unwrap();
    handle
        .issue(&revoked, NOW_MS + HOUR_MS, NOW_MS, limit(5))
        .unwrap();
    assert_eq!(
        handle.revoke(&TokenId::of(&revoked), NOW_MS).unwrap(),
        RevokeOutcome::Revoked
    );
    let conn = Connection::open(&path).unwrap();
    assert!(!is_live(&conn, &revoked, NOW_MS).unwrap());
    assert!(is_live(&conn, &kept, NOW_MS).unwrap());
    assert_eq!(
        handle.revoke(&TokenId::of(&revoked), NOW_MS).unwrap(),
        RevokeOutcome::Unknown
    );
}

#[test]
fn an_id_that_starts_two_tokens_revokes_neither() {
    let (_dir, path, mut handle) = file();
    let (one, two) = (hash_with_prefix(7, 1), hash_with_prefix(7, 2));
    insert_raw(&path, &one, i64::try_from(NOW_MS + HOUR_MS).unwrap());
    insert_raw(&path, &two, i64::try_from(NOW_MS + HOUR_MS).unwrap());
    assert_eq!(TokenId::of(&one), TokenId::of(&two));
    assert_eq!(
        handle.revoke(&TokenId::of(&one), NOW_MS).unwrap(),
        RevokeOutcome::Ambiguous
    );
    assert_eq!(handle.list(NOW_MS).unwrap().len(), 2);
}

#[test]
fn an_expired_token_is_not_revoked_it_is_unknown() {
    let (_dir, path, mut handle) = file();
    let old = new_token().hash();
    insert_raw(&path, &old, i64::try_from(NOW_MS).unwrap());
    assert_eq!(
        handle.revoke(&TokenId::of(&old), NOW_MS).unwrap(),
        RevokeOutcome::Unknown
    );
}

#[test]
fn a_file_that_does_not_exist_is_refused_and_not_created() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mailboxes.db");
    assert!(AdmissionTokenFile::open(&path).is_err());
    assert!(!path.exists());
}

#[test]
fn an_empty_file_and_a_file_of_another_schema_are_refused_and_left_alone() {
    let dir = tempfile::tempdir().unwrap();
    let empty = dir.path().join("empty.db");
    drop(Connection::open(&empty).unwrap());
    let before = std::fs::read(&empty).unwrap();
    assert!(matches!(
        AdmissionTokenFile::open(&empty),
        Err(StoreError::UnsupportedSchema { found: 0, .. })
    ));
    assert_eq!(std::fs::read(&empty).unwrap(), before);

    let older = dir.path().join("older.db");
    let conn = Connection::open(&older).unwrap();
    conn.execute_batch("CREATE TABLE t (x); PRAGMA user_version = 4;")
        .unwrap();
    drop(conn);
    let before = std::fs::read(&older).unwrap();
    assert!(matches!(
        AdmissionTokenFile::open(&older),
        Err(StoreError::UnsupportedSchema { found: 4, .. })
    ));
    assert_eq!(std::fs::read(&older).unwrap(), before);
}

#[test]
fn a_short_hash_is_refused_by_the_table_and_a_negative_expiry_is_never_listed() {
    let (_dir, path, handle) = file();
    // The table's own check refuses a short hash; a negative expiry it allows.
    let refused = Connection::open(&path).unwrap().execute(
        "INSERT INTO admission_tokens (hash, expires_at_ms) VALUES (x'0102', 5)",
        [],
    );
    assert!(refused.is_err());
    insert_raw(&path, &new_token().hash(), -1);
    // A negative expiry is below every time: never listed, so never read as one.
    assert_eq!(handle.list(0).unwrap(), []);
}

#[test]
fn a_stored_hash_that_is_not_32_bytes_is_corruption_and_its_row_is_not_used() {
    let (_dir, path, mut handle) = file();
    // The table's own check refuses a hash of another length, so a file that holds one was
    // written around it: the check is switched off on the connection that plants the row.
    let planted = Connection::open(&path).unwrap();
    planted
        .pragma_update(None, "ignore_check_constraints", true)
        .unwrap();
    planted
        .execute(
            "INSERT INTO admission_tokens (hash, expires_at_ms) VALUES (?1, ?2)",
            params![
                [0xCD_u8; 16].as_slice(),
                i64::try_from(NOW_MS + HOUR_MS).unwrap()
            ],
        )
        .unwrap();

    let listed = handle.list(NOW_MS);
    let revoked = handle.revoke(&TokenId::from_bytes([0xCD; TOKEN_ID_BYTES]), NOW_MS);

    assert!(
        matches!(
            listed,
            Err(StoreError::Corrupt(Corruption::TokenHashLength))
        ),
        "{listed:?}"
    );
    assert!(
        matches!(
            revoked,
            Err(StoreError::Corrupt(Corruption::TokenHashLength))
        ),
        "{revoked:?}"
    );
    let kept: i64 = planted
        .query_row("SELECT COUNT(*) FROM admission_tokens", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(kept, 1, "the refused revoke deleted nothing");
}
