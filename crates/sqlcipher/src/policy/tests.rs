// SPDX-License-Identifier: AGPL-3.0-only
//! The fixed policy: each row with its value and read back, the set-and-check
//! that refuses a value that does not read back, and the read of a pragma.
//! The rows on a keyed connection are tests of `backend`.

use super::{MEMORY_SECURITY, POLICY, PragmaSetting, read_pragma, set_and_check};
use crate::error::BackendError;
use crate::limited::LimitedConnection;

/// A connection from the in-memory opener.
fn in_memory() -> LimitedConnection {
    LimitedConnection::open_in_memory().ok().expect("in-memory")
}

/// The policy entry of `pragma`.
fn policy_entry(pragma: &str) -> PragmaSetting {
    *POLICY
        .iter()
        .find(|setting| setting.pragma == pragma)
        .unwrap_or_else(|| panic!("{pragma} is not in POLICY"))
}

/// A value that reads back differently from what the policy expects refuses
/// the connect (`PolicyNotApplied` with the name of the pragma): the same
/// check `apply_policy` runs on every connect, driven here with a wrong
/// expectation, so a pragma that would not read back as set cannot pass.
fn mismatch_is_refused(pragma: &'static str) {
    let setting = PragmaSetting {
        read_back: "not-the-read-back",
        ..policy_entry(pragma)
    };
    let refused = set_and_check(in_memory().connection(), &setting)
        .err()
        .map(|failure| failure.0);
    assert_eq!(
        refused,
        Some(BackendError::PolicyNotApplied(pragma)),
        "{pragma}"
    );
}

/// The cipher settings a file of this build is written with, pinned after the
/// key and before the first page is read, each with the text it reads back.
pub(crate) const CIPHER_PINS: [PragmaSetting; 6] = [
    PragmaSetting {
        pragma: "cipher_page_size",
        value: "4096",
        read_back: "4096",
    },
    PragmaSetting {
        pragma: "cipher_hmac_algorithm",
        value: "HMAC_SHA512",
        read_back: "HMAC_SHA512",
    },
    PragmaSetting {
        pragma: "cipher_kdf_algorithm",
        value: "PBKDF2_HMAC_SHA512",
        read_back: "PBKDF2_HMAC_SHA512",
    },
    PragmaSetting {
        pragma: "kdf_iter",
        value: "256000",
        read_back: "256000",
    },
    PragmaSetting {
        pragma: "cipher_use_hmac",
        value: "ON",
        read_back: "1",
    },
    PragmaSetting {
        pragma: "cipher_plaintext_header_size",
        value: "0",
        read_back: "0",
    },
];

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

/// Power loss: `EXTRA` also syncs the directory after the rollback journal is
/// deleted, so a committed change cannot come back as the journal's old pages.
/// `SQLite` reads `EXTRA` back as `3`.
#[test]
fn synchronous_is_extra_in_the_policy_and_reads_back_as_three() {
    let setting = policy_entry("synchronous");
    assert_eq!((setting.value, setting.read_back), ("EXTRA", "3"));
    let connection = in_memory();
    assert!(set_and_check(connection.connection(), &setting).is_ok());
}

#[test]
fn a_synchronous_value_that_does_not_read_back_refuses_the_open() {
    mismatch_is_refused("synchronous");
}

/// `fullfsync` makes `SQLite` ask macOS for `F_FULLFSYNC`; on other platforms
/// the flag is stored and read back but has no effect.
#[test]
fn fullfsync_is_on_in_the_policy_and_reads_back_as_one() {
    let setting = policy_entry("fullfsync");
    assert_eq!((setting.value, setting.read_back), ("ON", "1"));
    let connection = in_memory();
    assert!(set_and_check(connection.connection(), &setting).is_ok());
}

#[test]
fn a_fullfsync_value_that_does_not_read_back_refuses_the_open() {
    mismatch_is_refused("fullfsync");
}

/// Every cipher setting is a row of the policy, with its value and its read
/// back, so a library whose defaults moved refuses the file instead of
/// reading it with other settings.
#[test]
fn the_cipher_settings_are_pinned_in_the_policy() {
    for pin in CIPHER_PINS {
        let setting = policy_entry(pin.pragma);
        assert_eq!(
            (setting.value, setting.read_back),
            (pin.value, pin.read_back),
            "{}",
            pin.pragma
        );
    }
}

#[test]
fn a_cipher_setting_that_does_not_read_back_refuses_the_open() {
    for pin in CIPHER_PINS {
        mismatch_is_refused(pin.pragma);
    }
}

/// The settings that are not cipher pins, with the text each reads back:
/// no log of the cipher, secure deletion, the rollback journal deleted after
/// each commit, temporary tables in memory.
#[test]
fn the_other_settings_of_the_policy_have_their_values() {
    for (pragma, value, read_back) in [
        ("cipher_log_level", "NONE", "NONE"),
        ("secure_delete", "ON", "1"),
        ("journal_mode", "DELETE", "delete"),
        ("temp_store", "MEMORY", "2"),
    ] {
        let setting = policy_entry(pragma);
        assert_eq!(
            (setting.value, setting.read_back),
            (value, read_back),
            "{pragma}"
        );
    }
    assert_eq!(POLICY.len(), CIPHER_PINS.len() + 4 + 2, "no other row");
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
