// SPDX-License-Identifier: AGPL-3.0-only
//! The fixed pragma policy of a store connection, each value set and read
//! back (spec section 3.3, ADR 0002 section 2.11.1): a value that does not
//! read back refuses the connect with [`BackendError::PolicyNotApplied`].
//!
//! The cipher settings are pinned to the values `SQLCipher` 4.20.0 writes, so
//! a file of this build never opens under another page size, HMAC or KDF
//! setting, and a library whose defaults moved refuses it instead of reading
//! it some other way.

use rusqlite::{Connection, OptionalExtension as _};

use crate::error::{BackendError, Failure};

/// One pragma of the policy: the value set and the value it must read back.
/// Rows are written as struct literals, so the two texts are named at every
/// row and cannot swap by position.
#[derive(Debug, Clone, Copy)]
pub(crate) struct PragmaSetting {
    pub(crate) pragma: &'static str,
    pub(crate) value: &'static str,
    pub(crate) read_back: &'static str,
}

/// `SQLCipher`'s process-wide memory wiping, applied before any key.
pub(crate) const MEMORY_SECURITY: PragmaSetting = PragmaSetting {
    pragma: "cipher_memory_security",
    value: "ON",
    read_back: "1",
};

/// The policy, in the order it is applied after the key and before the first
/// page is read.
pub(crate) const POLICY: &[PragmaSetting] = &[
    PragmaSetting {
        pragma: "cipher_log_level",
        value: "NONE",
        read_back: "NONE",
    },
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
    PragmaSetting {
        pragma: "secure_delete",
        value: "ON",
        read_back: "1",
    },
    PragmaSetting {
        pragma: "journal_mode",
        value: "DELETE",
        read_back: "delete",
    },
    PragmaSetting {
        pragma: "temp_store",
        value: "MEMORY",
        read_back: "2",
    },
    PragmaSetting {
        pragma: "synchronous",
        value: "EXTRA",
        read_back: "3",
    },
    PragmaSetting {
        pragma: "fullfsync",
        value: "ON",
        read_back: "1",
    },
];

/// Applies [`POLICY`] in its order.
pub(crate) fn apply_policy(connection: &Connection) -> Result<(), Failure> {
    POLICY
        .iter()
        .try_for_each(|setting| set_and_check(connection, setting))
}

/// Sets one pragma and reads it back. `journal_mode` returns a row and the
/// others none, so the statement runs as a batch and is read separately.
pub(crate) fn set_and_check(
    connection: &Connection,
    setting: &PragmaSetting,
) -> Result<(), Failure> {
    let PragmaSetting {
        pragma,
        value,
        read_back,
    } = *setting;
    connection.execute_batch(&format!("PRAGMA {pragma} = {value};"))?;
    if read_pragma(connection, pragma)?.eq_ignore_ascii_case(read_back) {
        Ok(())
    } else {
        Err(BackendError::PolicyNotApplied(pragma).into())
    }
}

/// The value of `pragma` as text; an empty text when it has none.
pub(crate) fn read_pragma(
    connection: &Connection,
    pragma: &'static str,
) -> Result<String, Failure> {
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

#[cfg(test)]
pub(crate) mod tests;
