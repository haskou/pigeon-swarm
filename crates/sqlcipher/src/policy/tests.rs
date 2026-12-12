// SPDX-License-Identifier: AGPL-3.0-only
//! The fixed policy: each row with its value and read back, the set-and-check
//! that refuses a value that does not read back, and the read of a pragma.
//! The rows on a keyed connection are a test of `backend`.

use super::{MEMORY_SECURITY, POLICY, PragmaSetting, read_pragma, set_and_check};
use crate::error::BackendError;
use crate::limited::LimitedConnection;

/// A connection from the in-memory opener.
fn in_memory() -> LimitedConnection {
    LimitedConnection::open_in_memory().ok().expect("in-memory")
}

#[test]
fn the_memory_security_setting_is_on_and_not_part_of_the_after_key_policy() {
    assert_eq!(
        (MEMORY_SECURITY.value, MEMORY_SECURITY.read_back),
        ("ON", "1")
    );
    assert!(
        POLICY
            .iter()
            .all(|setting| setting.pragma != MEMORY_SECURITY.pragma)
    );
}

/// Every row of the policy in its order, with its value and read back, and no
/// other row; rows two to seven pin the cipher settings of a file of this
/// build. `synchronous` `EXTRA` syncs the directory after the journal is
/// deleted, so a committed change cannot come back after a power loss as the
/// journal's old pages; `fullfsync` (`F_FULLFSYNC`) acts on macOS only.
#[test]
fn the_policy_has_its_rows_in_their_order() {
    let rows: Vec<_> = POLICY
        .iter()
        .map(|setting| (setting.pragma, setting.value, setting.read_back))
        .collect();
    assert_eq!(
        rows,
        [
            ("cipher_log_level", "NONE", "NONE"),
            ("cipher_page_size", "4096", "4096"),
            ("cipher_hmac_algorithm", "HMAC_SHA512", "HMAC_SHA512"),
            (
                "cipher_kdf_algorithm",
                "PBKDF2_HMAC_SHA512",
                "PBKDF2_HMAC_SHA512"
            ),
            ("kdf_iter", "256000", "256000"),
            ("cipher_use_hmac", "ON", "1"),
            ("cipher_plaintext_header_size", "0", "0"),
            ("secure_delete", "ON", "1"),
            ("journal_mode", "DELETE", "delete"),
            ("temp_store", "MEMORY", "2"),
            ("synchronous", "EXTRA", "3"),
            ("fullfsync", "ON", "1"),
        ]
    );
}

/// A value that reads back differently from what the row expects refuses the
/// connect with `PolicyNotApplied` and the name of the pragma: the check
/// `apply_policy` runs on every connect, driven for every row with a wrong
/// expectation. The rows read back on a keyed connection are a test of
/// `backend`.
#[test]
fn a_policy_value_that_does_not_read_back_refuses_the_open() {
    let connection = in_memory();
    for row in POLICY {
        let setting = PragmaSetting {
            read_back: "not-the-read-back",
            ..*row
        };
        let refused = set_and_check(connection.connection(), &setting)
            .err()
            .map(|failure| failure.0);
        assert_eq!(
            refused,
            Some(BackendError::PolicyNotApplied(row.pragma)),
            "{}",
            row.pragma
        );
    }
}

/// A pragma read gives its integer value as text, and an empty text for a
/// pragma with no value.
#[test]
fn a_pragma_reads_as_text_and_a_pragma_with_no_value_as_empty() {
    let connection = in_memory();
    assert_eq!(
        read_pragma(connection.connection(), "user_version")
            .ok()
            .as_deref(),
        Some("0")
    );
    assert_eq!(
        read_pragma(connection.connection(), "foreign_key_check")
            .ok()
            .as_deref(),
        Some("")
    );
}
