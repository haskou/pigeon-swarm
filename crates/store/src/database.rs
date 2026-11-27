// SPDX-License-Identifier: AGPL-3.0-only
//! The `SQLCipher` database and its fixed policy (spec §3.3, ADR 0006 section
//! 2.3).
//!
//! | Pragma | Value | Why |
//! |---|---|---|
//! | `key` | `x'<64 hex>'` | raw-key mode: the database key is already a random 256-bit key wrapped under the root key, so no PBKDF2 |
//! | `cipher_memory_security` | `ON` | `SQLCipher` wipes its own key and page buffers; the bundled build has it off by default (ADR 0006 M4, measured). It is a process-wide setting, so it is switched on once per process on a throwaway in-memory connection and checked again on each connection, **before** the key statement, so the key's own buffers are already wiped |
//! | `cipher_log_level` | `NONE` | no `SQLCipher` log output at all (default `WARN`, measured) |
//! | `secure_delete` | `ON` | deleted rows are overwritten with zeros, so a deleted secret is not left in a free page |
//! | `journal_mode` | `DELETE` | rollback journal, removed at commit; no WAL, whose old frames keep superseded pages until a checkpoint (ADR 0006 section 2.3) |
//! | `temp_store` | `MEMORY` | temporary tables and indices never reach a temporary file |
//! | `synchronous` | `EXTRA` | a committed change survives power loss: `EXTRA` also syncs the directory after the rollback journal is deleted, so a committed revocation, ratchet advance or secret deletion cannot come back as the journal's old pages. Reads back as `3` |
//! | `fullfsync` | `ON` | on macOS `SQLite` asks for `F_FULLFSYNC`, because plain `fsync` there does not flush the drive's cache. On other platforms the flag is stored and reads back as `1` but changes nothing |
//!
//! `cipher_status` is a check, not a policy value: after every statement the store reads it, and a connection on which a page failed its
//! HMAC reads `0`, so the statement fails with [`StoreError::PageAuthentication`] whatever it returned (`SQLCipher` hands such a page on, zeroed).
//!
//! The page HMAC does not say which version of the file a page belongs to, so
//! the rows carry their own tags and the file a keyed sum of them (ADR 0002
//! section 2.12): a row read checks its tag ([`StoreError::RecordAuthentication`],
//! module `rows`), and an open checks the pages (`PRAGMA quick_check`), the
//! sum and the name order of the rows ([`StoreError::RecordSetAuthentication`],
//! module `record_set`).
//!
//! Order on every open: the limit of attached databases (0, so no SQL text
//! attaches or vacuums into a file; spec section 3.15.7), memory security
//! (proved by a `MemorySecurityOn` value, which the key step requires), the
//! key, the `cipher_version` check, the rest of the policy, then the tables
//! (made by a creation, required by an open), the check of the record set and
//! the format record (written by a creation, required by an open).
//! Every value is set and read back; a value that does not read back
//! as set fails the open ([`StoreError::PolicyNotApplied`]), and an empty
//! `cipher_version` (a plain `SQLite`) fails it before any data is written.

use std::path::Path;
use std::sync::OnceLock;

use pigeon_crypto::local_protection::database_key::DatabaseKey;
use pigeon_crypto::local_protection::record_tag::RecordKeys;
use pigeon_platform::key_files::create_new_private;
use rusqlite::limits::Limit;
use rusqlite::{Connection, OpenFlags, OptionalExtension as _, ffi};
use zeroize::Zeroizing;

use self::rows::Rows;
use crate::error::StoreError;
use crate::sessions::refuse_reserved_name;

mod profile_format;
mod record_set;
mod rows;
mod transaction;

#[cfg(test)]
mod attach_tests;

pub(crate) use self::transaction::RecordWriter;
pub use self::transaction::Transaction;

/// `SQLCipher`'s process-wide memory wiping, applied before any key.
const MEMORY_SECURITY: (&str, &str, &str) = ("cipher_memory_security", "ON", "1");

/// The policy, in the order it is applied after the key. `(pragma, value set,
/// value read back)`.
const POLICY: &[(&str, &str, &str)] = &[
    ("cipher_log_level", "NONE", "NONE"),
    ("secure_delete", "ON", "1"),
    ("journal_mode", "DELETE", "delete"),
    ("temp_store", "MEMORY", "2"),
    ("synchronous", "EXTRA", "3"),
    ("fullfsync", "ON", "1"),
];

/// The number of databases a store connection may attach: none. `ATTACH`,
/// `VACUUM INTO` and `VACUUM` (and `sqlcipher_export`, which attaches) then fail
/// on every store connection and create no file (spec section 3.15.7). No
/// pragma changes a limit, so no SQL text can lift it.
const ATTACHED_DATABASES: i32 = 0;

/// An open, keyed `SQLCipher` database with the policy applied, and the
/// record keys of its rows (derived from the database key at the connect,
/// dropped with it).
pub struct Database {
    connection: Connection,
    keys: RecordKeys,
}

/// What a connect does with the tables: a creation makes them, an open
/// requires them.
#[derive(Clone, Copy)]
enum Tables {
    Create,
    Require,
}

impl Database {
    /// Creates the database file of a new profile.
    ///
    /// # Errors
    ///
    /// [`StoreError::DatabaseFile`] when the file already exists, and the
    /// errors of [`Database::open`]; after such an error the new, empty file
    /// is removed again.
    pub fn create(path: &Path, key: &DatabaseKey) -> Result<Self, StoreError> {
        // Exclusive create (`O_EXCL`), not check-then-act: a second creator
        // fails here instead of keying someone else's file. An empty file is
        // an empty database for SQLite.
        // Owner-only (0600 on unix), like the key files next to it: defence in
        // depth for a database whose key an attacker cannot get (ADR 0008
        // section 2.10).
        create_new_private(path).map_err(|error| match error.kind() {
            std::io::ErrorKind::AlreadyExists => StoreError::DatabaseFile,
            _ => StoreError::from(error),
        })?;
        Self::connect(path, key, Tables::Create).inspect_err(|_| {
            // The file is the one created just above and holds no data yet:
            // remove it so that a retry of the creation can work. Its own
            // removal error must not hide the open error.
            #[expect(
                clippy::disallowed_methods,
                reason = "reviewed site: removes the empty file this call created when its first connect fails"
            )]
            let _ = std::fs::remove_file(path);
        })
    }

    /// Opens the database of an existing profile.
    ///
    /// # Errors
    ///
    /// [`StoreError::DatabaseFile`] when the file is missing,
    /// [`StoreError::WrongDatabaseKey`], [`StoreError::NotSqlcipher`],
    /// [`StoreError::PolicyNotApplied`], [`StoreError::Sqlite`],
    /// [`StoreError::PageAuthentication`], and
    /// [`StoreError::RecordSetAuthentication`] when the file lacks a table or
    /// its head, when its pages fail `PRAGMA quick_check`, when the tags of
    /// its rows do not sum to its head, or when its rows are not in strictly
    /// increasing name order (some of its pages come from an older copy of
    /// the file), and [`StoreError::ProfileFormat`] when it has no format
    /// record or one this build does not write (nothing is migrated).
    pub fn open(path: &Path, key: &DatabaseKey) -> Result<Self, StoreError> {
        if !path.is_file() {
            return Err(StoreError::DatabaseFile);
        }
        Self::connect(path, key, Tables::Require)
    }

    fn connect(path: &Path, key: &DatabaseKey, tables: Tables) -> Result<Self, StoreError> {
        let memory_security = enable_memory_security()?;
        let connection = open_connection(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        let keyed = check_memory_security(&connection)
            .and_then(|()| apply_key(&connection, key, memory_security))
            .and_then(|()| check_sqlcipher(&connection))
            .and_then(|()| apply_policy(&connection))
            // Making or requiring the tables reads page 1 at the latest: a wrong
            // key fails here if no pragma above touched the file. The
            // authentication check is last, so a wrong key stays
            // `WrongDatabaseKey` (mapped below).
            .and_then(|()| match tables {
                Tables::Create => record_set::create(&connection),
                Tables::Require => record_set::require_tables(&connection),
            })
            .and_then(|()| authenticated(&connection, Ok(())));
        match keyed {
            Ok(()) => {
                let keys = key.record_keys()?;
                authenticated(&connection, record_set::verify(&connection, &keys))?;
                let database = Self { connection, keys };
                match tables {
                    Tables::Create => database
                        .transaction(|transaction| profile_format::write(&transaction.rows))?,
                    Tables::Require => profile_format::require(&database.rows())?,
                }
                Ok(database)
            }
            // SQLCipher reports a page that does not decrypt as "not a database".
            Err(StoreError::Sqlite(ffi::SQLITE_NOTADB)) => Err(StoreError::WrongDatabaseKey),
            Err(error) => Err(error),
        }
    }

    /// The rows, for a read outside a transaction; every change goes through
    /// [`Database::transaction`].
    const fn rows(&self) -> Rows<'_> {
        Rows {
            connection: &self.connection,
            keys: &self.keys,
        }
    }

    /// Stores `value` under `name`, replacing an older value.
    ///
    /// # Errors
    ///
    /// [`SessionError::ReservedRecordName`](crate::error::SessionError::ReservedRecordName) when `name` is in the namespace of
    /// the sessions table (nothing is written), [`StoreError::Sqlite`],
    /// [`StoreError::PageAuthentication`], [`StoreError::RecordAuthentication`]
    /// when the row it replaces does not match its tag (nothing is written).
    pub fn put(&self, name: &str, value: &[u8]) -> Result<(), StoreError> {
        refuse_reserved_writer_name(name)?;
        self.transaction(|transaction| transaction.rows.put(name, value))
    }

    /// Stores `value` under `name` only when no value is stored there yet.
    /// Returns `true` when this call inserted it and `false` when a value was
    /// already there (which is left untouched).
    ///
    /// One `IMMEDIATE` transaction, so the check and the insert are atomic
    /// across handles and processes on the same file: of two callers racing on
    /// a missing name, exactly one gets `true` (`SQLite` serializes writers; a
    /// busy writer waits for the driver's default busy timeout).
    ///
    /// # Errors
    ///
    /// [`SessionError::ReservedRecordName`](crate::error::SessionError::ReservedRecordName) when `name` is in the namespace of
    /// the sessions table (nothing is written), [`StoreError::Sqlite`],
    /// [`StoreError::PageAuthentication`], [`StoreError::RecordAuthentication`]
    /// when the row already there does not match its tag.
    pub fn put_if_absent(&self, name: &str, value: &[u8]) -> Result<bool, StoreError> {
        refuse_reserved_writer_name(name)?;
        self.transaction(|transaction| transaction.rows.put_if_absent(name, value))
    }

    /// Replaces the value under `name` by `value` only if the stored value is
    /// still exactly `expected`: a compare-and-swap. Returns `true` when this
    /// call replaced it and `false` when the name is missing or holds another
    /// value (which is left untouched).
    ///
    /// One `IMMEDIATE` transaction, so the comparison and the write are
    /// atomic across handles and processes on the same file: of two callers
    /// that both read `expected`, exactly one gets `true`.
    ///
    /// # Errors
    ///
    /// [`SessionError::ReservedRecordName`](crate::error::SessionError::ReservedRecordName) when `name` is in the namespace of
    /// the sessions table (nothing is written), [`StoreError::Sqlite`],
    /// [`StoreError::PageAuthentication`], [`StoreError::RecordAuthentication`]
    /// when the stored row does not match its tag (nothing is written).
    pub fn replace_if(
        &self,
        name: &str,
        expected: &[u8],
        value: &[u8],
    ) -> Result<bool, StoreError> {
        refuse_reserved_writer_name(name)?;
        self.transaction(|transaction| transaction.rows.replace_if(name, expected, value))
    }

    /// The value under `name`, in a zeroizing buffer (records may be secrets),
    /// returned only after its tag verified.
    ///
    /// # Errors
    ///
    /// [`StoreError::Sqlite`], [`StoreError::PageAuthentication`],
    /// [`StoreError::RecordAuthentication`] when the row does not match its
    /// tag (nothing is returned).
    pub fn get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, StoreError> {
        self.rows().get(name)
    }

    /// The names of the records whose name starts with `prefix`, in name
    /// order. Names are not secret, and no tag is checked here: a caller reads
    /// a value through [`Database::get`], which checks it.
    ///
    /// # Errors
    ///
    /// [`StoreError::Sqlite`], [`StoreError::PageAuthentication`].
    pub fn names_with_prefix(&self, prefix: &str) -> Result<Vec<String>, StoreError> {
        let names = self
            .connection
            .prepare(
                "SELECT name FROM records WHERE substr(name, 1, length(?1)) = ?1 ORDER BY name",
            )
            .and_then(|mut statement| {
                statement
                    .query_map([prefix], |row| row.get::<_, String>(0))?
                    .collect::<Result<Vec<_>, _>>()
            })
            .map_err(StoreError::from);
        authenticated(&self.connection, names)
    }

    /// Removes the value under `name` (overwritten with zeros on disk by
    /// `secure_delete`).
    ///
    /// # Errors
    ///
    /// [`StoreError::Sqlite`], [`StoreError::PageAuthentication`],
    /// [`StoreError::RecordAuthentication`] when the row does not match its
    /// tag (nothing is removed).
    pub fn delete(&self, name: &str) -> Result<(), StoreError> {
        profile_format::refuse_format_name(name)?;
        self.transaction(|transaction| transaction.rows.delete(name))
            .map(drop)
    }

    /// The value of `pragma` as text, for the policy checks and the tests.
    ///
    /// # Errors
    ///
    /// [`StoreError::Sqlite`], [`StoreError::PageAuthentication`].
    pub fn pragma(&self, pragma: &'static str) -> Result<String, StoreError> {
        authenticated(&self.connection, read_pragma(&self.connection, pragma))
    }
}

/// The refusal of every generic writer of [`Database`] and [`Transaction`]: the
/// namespace of the sessions table and the name of the profile format record.
/// Nothing is written when it refuses.
fn refuse_reserved_writer_name(name: &str) -> Result<(), StoreError> {
    profile_format::refuse_format_name(name)?;
    refuse_reserved_name(name)
}

/// The one authentication check, run after every statement of the store.
/// `SQLCipher` zeroes a page whose HMAC fails, hands it to `SQLite` as read and
/// keeps `cipher_status` at `0` on the connection from then on. A status that
/// is not `1` fails the statement with [`StoreError::PageAuthentication`],
/// whatever `result` holds; a status that cannot be read is that read's error.
fn authenticated<T>(
    connection: &Connection,
    result: Result<T, StoreError>,
) -> Result<T, StoreError> {
    if read_pragma(connection, "cipher_status")? == "1" {
        result
    } else {
        Err(StoreError::PageAuthentication)
    }
}

/// The one opener of the store: opens the database file at `path` with
/// `flags` (read-write, never with create; its callers pass
/// `SQLITE_OPEN_READ_WRITE`) and sets its limit of attached databases before
/// any SQL text runs on it (spec section 3.15.7). Every connection of
/// [`Database`] comes from here.
fn open_connection(path: &Path, flags: OpenFlags) -> Result<Connection, StoreError> {
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed site: the one opener of the store's database, read-write and never with create"
    )]
    let connection =
        Connection::open_with_flags(path, flags.union(OpenFlags::SQLITE_OPEN_NO_MUTEX))?;
    refuse_attached_databases(&connection)?;
    Ok(connection)
}

/// A connection to a new in-memory database with the same limit of attached
/// databases as [`open_connection`], set before any SQL text: an in-memory
/// connection could otherwise attach a file. The throwaway connection of
/// [`enable_memory_security`] comes from here.
fn open_memory_connection() -> Result<Connection, StoreError> {
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed site: the one in-memory opener of the store, which sets the limit before any SQL"
    )]
    let connection = Connection::open_in_memory()?;
    refuse_attached_databases(&connection)?;
    Ok(connection)
}

/// Sets the limit of attached databases of `connection` to
/// [`ATTACHED_DATABASES`]; the first step on every connection, before any SQL
/// text. An error fails the connect.
fn refuse_attached_databases(connection: &Connection) -> Result<(), StoreError> {
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed site: the one limit call of the store, which closes every SQL route to a file"
    )]
    let _previous = connection.set_limit(Limit::SQLITE_LIMIT_ATTACHED, ATTACHED_DATABASES)?;
    Ok(())
}

/// Proof that `SQLCipher`'s process-wide memory security is on; the key step
/// takes one, so no key reaches `SQLCipher` before it.
#[derive(Debug, Clone, Copy)]
struct MemorySecurityOn(());

/// Switches `cipher_memory_security` on once per process, on a throwaway
/// in-memory connection that never holds a key, and reads it back.
fn enable_memory_security() -> Result<MemorySecurityOn, StoreError> {
    static ENABLED: OnceLock<Result<(), StoreError>> = OnceLock::new();
    let enabled = ENABLED.get_or_init(|| {
        let throwaway = open_memory_connection()?;
        set_and_check(&throwaway, MEMORY_SECURITY)
    });
    (*enabled).map(|()| MemorySecurityOn(()))
}

/// The setting is global, so a new connection must already read it as on.
fn check_memory_security(connection: &Connection) -> Result<(), StoreError> {
    set_and_check(connection, MEMORY_SECURITY)
}

/// The key statement; only after memory security is on.
fn apply_key(
    connection: &Connection,
    key: &DatabaseKey,
    _memory_security: MemorySecurityOn,
) -> Result<(), StoreError> {
    key.with_sqlcipher_key_statement(|statement| {
        connection
            .execute_batch(statement)
            .map_err(StoreError::from)
    })
}

/// A non-empty `cipher_version`: the linked library is `SQLCipher`. A
/// failing query is reported as itself, not hidden.
fn check_sqlcipher(connection: &Connection) -> Result<(), StoreError> {
    if read_pragma(connection, "cipher_version")?.is_empty() {
        Err(StoreError::NotSqlcipher)
    } else {
        Ok(())
    }
}

fn apply_policy(connection: &Connection) -> Result<(), StoreError> {
    POLICY
        .iter()
        .try_for_each(|setting| set_and_check(connection, *setting))
}

/// Sets one pragma and reads it back. `journal_mode` returns a row and the
/// others none, so the statement runs as a batch and is read separately.
fn set_and_check(
    connection: &Connection,
    (pragma, value, expected): (&'static str, &str, &str),
) -> Result<(), StoreError> {
    connection.execute_batch(&format!("PRAGMA {pragma} = {value};"))?;
    if read_pragma(connection, pragma)?.eq_ignore_ascii_case(expected) {
        Ok(())
    } else {
        Err(StoreError::PolicyNotApplied(pragma))
    }
}

fn read_pragma(connection: &Connection, pragma: &'static str) -> Result<String, StoreError> {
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
mod tests {
    use super::*;
    use crate::test_fixture::real_keys;

    /// A database created with a real key of the chain (Argon2id at the test
    /// cost, then `create_database_key`), as every profile is.
    fn keyed_database(directory: &Path) -> Database {
        let (_, database_key, _) = real_keys("database unit test password");
        Database::create(&directory.join("profile.db"), &database_key).expect("create database")
    }

    /// `major.minor.patch` of a `SQLite` version text, as numbers: a text
    /// compare would put `3.9.0` above `3.54.0`.
    fn parse_version(text: &str) -> (u64, u64, u64) {
        let mut parts = text
            .split('.')
            .map(|part| part.parse::<u64>().expect("a number"));
        let mut next = || parts.next().expect("three parts");
        (next(), next(), next())
    }

    #[test]
    fn a_version_is_compared_by_number_and_not_by_text() {
        assert!(parse_version("3.9.0") < parse_version("3.54.0"));
        assert!(parse_version("3.53.4") < parse_version("3.54.0"));
        assert!(parse_version("3.54.1") >= parse_version("3.54.0"));
        assert!(parse_version("3.100.0") > parse_version("3.54.0"));
    }

    /// RUSTSEC-2026-0459: `SQLite` before 3.54.0 returns
    /// uninitialised page-cache memory for a database opened beside a `-wal`
    /// file of another page size. The version is read from the keyed
    /// connection of a profile, so it is the library the store links, and not
    /// a header constant, the lockfile or the crate metadata.
    #[test]
    fn the_linked_sqlite_of_a_keyed_connection_is_3_54_0_or_later() {
        let directory = tempfile::tempdir().expect("tempdir");
        let database = keyed_database(directory.path());
        let version: String = database
            .connection
            .query_row("SELECT sqlite_version()", [], |row| row.get(0))
            .expect("sqlite_version");
        assert!(
            parse_version(&version) >= (3, 54, 0),
            "the linked SQLite is {version}, RUSTSEC-2026-0459 is fixed in 3.54.0"
        );
    }

    /// The `SQLCipher` build of the store takes its cryptography from the
    /// vendored `OpenSSL` and not from the libtomcrypt sources that
    /// `sqlcipher-src` also carries (ADR 0006 section 2.3).
    #[test]
    fn the_cipher_provider_of_a_keyed_connection_is_openssl() {
        let directory = tempfile::tempdir().expect("tempdir");
        let database = keyed_database(directory.path());
        assert_eq!(
            database.pragma("cipher_provider").expect("cipher_provider"),
            "openssl"
        );
    }

    /// The process-wide setting is on before any
    /// key exists: a fresh connection that was never keyed already reads it
    /// as on. The key step itself cannot run without the `MemorySecurityOn`
    /// proof (a compile-time order), and `connect` checks it again first.
    #[test]
    fn memory_security_is_on_before_any_key_statement() {
        let proof = enable_memory_security().expect("SQLCipher accepts the setting");
        let never_keyed = open_memory_connection().expect("in-memory");
        assert_eq!(
            read_pragma(&never_keyed, "cipher_memory_security").expect("read"),
            "1"
        );
        let _: fn(&Connection, &DatabaseKey, MemorySecurityOn) -> Result<(), StoreError> =
            apply_key;
        let _ = proof;
    }

    #[test]
    fn the_memory_security_setting_is_not_part_of_the_after_key_policy() {
        assert!(
            POLICY
                .iter()
                .all(|(pragma, _, _)| *pragma != MEMORY_SECURITY.0)
        );
    }

    /// The policy entry of `pragma`, as `(set, read back)`.
    fn policy_entry(pragma: &str) -> (&'static str, &'static str) {
        POLICY
            .iter()
            .find(|(name, _, _)| *name == pragma)
            .map_or_else(
                || panic!("{pragma} is not in POLICY"),
                |(_, value, read_back)| (*value, *read_back),
            )
    }

    /// A value that reads back differently from what the policy expects
    /// refuses the open (`PolicyNotApplied`): the same check `apply_policy`
    /// runs on every open, driven here with a wrong expectation for the
    /// pragma, so a pragma that would not read back as set cannot pass.
    fn mismatch_is_refused(pragma: &'static str) {
        let (value, _) = policy_entry(pragma);
        let connection = open_memory_connection().expect("in-memory");
        let refused = set_and_check(&connection, (pragma, value, "not-the-read-back"));
        assert!(
            matches!(refused, Err(StoreError::PolicyNotApplied(name)) if name == pragma),
            "{pragma}: {refused:?}"
        );
    }

    /// Power loss: `EXTRA` also syncs the directory after
    /// the rollback journal is deleted, so a committed change cannot come back
    /// as the journal's old pages. `SQLite` reads `EXTRA` back as `3`.
    #[test]
    fn synchronous_is_extra_in_the_policy_and_reads_back_as_three() {
        assert_eq!(policy_entry("synchronous"), ("EXTRA", "3"));
        let connection = open_memory_connection().expect("in-memory");
        set_and_check(&connection, ("synchronous", "EXTRA", "3")).expect("accepted");
    }

    #[test]
    fn a_synchronous_value_that_does_not_read_back_refuses_the_open() {
        mismatch_is_refused("synchronous");
    }

    /// `fullfsync` makes `SQLite` ask macOS for `F_FULLFSYNC`; on other
    /// platforms the flag is stored and read back but has no effect.
    #[test]
    fn fullfsync_is_on_in_the_policy_and_reads_back_as_one() {
        assert_eq!(policy_entry("fullfsync"), ("ON", "1"));
        let connection = open_memory_connection().expect("in-memory");
        set_and_check(&connection, ("fullfsync", "ON", "1")).expect("accepted");
    }

    #[test]
    fn a_fullfsync_value_that_does_not_read_back_refuses_the_open() {
        mismatch_is_refused("fullfsync");
    }
}
