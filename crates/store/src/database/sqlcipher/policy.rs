// SPDX-License-Identifier: AGPL-3.0-only
//! The fixed pragma policy of a store connection, each value set and read
//! back (spec section 3.3, ADR 0006 section 2.3.1): a value that does not
//! read back refuses the connect with [`StoreError::BackendPolicyNotApplied`].
//!
//! The cipher settings are pinned to the values `SQLCipher` 4.20.0 writes, so
//! a file of this build never opens under another page size, HMAC or KDF
//! setting, and a library whose defaults moved refuses it instead of reading
//! it some other way.

use rusqlite::{Connection, OptionalExtension as _};

use crate::error::StoreError;

/// One pragma of the policy: the value set and the value it must read back.
#[derive(Debug, Clone, Copy)]
pub(super) struct PragmaSetting {
    pub(super) pragma: &'static str,
    pub(super) value: &'static str,
    pub(super) read_back: &'static str,
}

/// A row of [`POLICY`].
const fn setting(
    pragma: &'static str,
    value: &'static str,
    read_back: &'static str,
) -> PragmaSetting {
    PragmaSetting {
        pragma,
        value,
        read_back,
    }
}

/// `SQLCipher`'s process-wide memory wiping, applied before any key.
pub(super) const MEMORY_SECURITY: PragmaSetting = setting("cipher_memory_security", "ON", "1");

/// The policy, in the order it is applied after the key and before the first
/// page is read.
pub(super) const POLICY: &[PragmaSetting] = &[
    setting("cipher_log_level", "NONE", "NONE"),
    setting("cipher_page_size", "4096", "4096"),
    setting("cipher_hmac_algorithm", "HMAC_SHA512", "HMAC_SHA512"),
    setting(
        "cipher_kdf_algorithm",
        "PBKDF2_HMAC_SHA512",
        "PBKDF2_HMAC_SHA512",
    ),
    setting("kdf_iter", "256000", "256000"),
    setting("cipher_use_hmac", "ON", "1"),
    setting("cipher_plaintext_header_size", "0", "0"),
    setting("secure_delete", "ON", "1"),
    setting("journal_mode", "DELETE", "delete"),
    setting("temp_store", "MEMORY", "2"),
    setting("synchronous", "EXTRA", "3"),
    setting("fullfsync", "ON", "1"),
];

/// Applies [`POLICY`] in its order.
pub(super) fn apply_policy(connection: &Connection) -> Result<(), StoreError> {
    POLICY
        .iter()
        .try_for_each(|setting| set_and_check(connection, setting))
}

/// Sets one pragma and reads it back. `journal_mode` returns a row and the
/// others none, so the statement runs as a batch and is read separately.
pub(super) fn set_and_check(
    connection: &Connection,
    setting: &PragmaSetting,
) -> Result<(), StoreError> {
    let PragmaSetting {
        pragma,
        value,
        read_back,
    } = *setting;
    connection.execute_batch(&format!("PRAGMA {pragma} = {value};"))?;
    if read_pragma(connection, pragma)?.eq_ignore_ascii_case(read_back) {
        Ok(())
    } else {
        Err(StoreError::BackendPolicyNotApplied(pragma))
    }
}

/// The value of `pragma` as text; an empty text when it has none.
pub(super) fn read_pragma(
    connection: &Connection,
    pragma: &'static str,
) -> Result<String, StoreError> {
    let value = connection
        .query_row(&format!("PRAGMA {pragma};"), [], |row| {
            row.get::<_, rusqlite::types::Value>(0)
        })
        .optional()?;
    Ok(match value {
        Some(rusqlite::types::Value::Text(text)) => text,
        Some(rusqlite::types::Value::Integer(number)) => number.to_string(),
        Some(_) | None => String::new(),
    })
}
