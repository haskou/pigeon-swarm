// SPDX-License-Identifier: AGPL-3.0-only
//! The item paths of `rusqlite` that the file-ban block of `crates/store` names, with the
//! signatures of `rusqlite` 0.42.0 and no behaviour, in the order of `store-file-bans-planted.txt`.

use std::path::Path;

/// `rusqlite::Error`.
pub struct Error;

/// `rusqlite::Result`.
pub type Result<T> = std::result::Result<T, Error>;

/// `rusqlite::OpenFlags`.
pub struct OpenFlags(i32);

impl OpenFlags {
    /// `rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE`.
    pub const SQLITE_OPEN_READ_WRITE: Self = Self(0x2);
}

/// `rusqlite::Connection`.
pub struct Connection;

impl Connection {
    /// `rusqlite::Connection::open`.
    pub fn open<P: AsRef<Path>>(_path: P) -> Result<Self> {
        Err(Error)
    }

    /// `rusqlite::Connection::open_with_flags`.
    pub fn open_with_flags<P: AsRef<Path>>(_path: P, _flags: OpenFlags) -> Result<Self> {
        Err(Error)
    }

    /// `rusqlite::Connection::open_with_flags_and_vfs`.
    pub fn open_with_flags_and_vfs<P: AsRef<Path>, V>(
        _path: P,
        _flags: OpenFlags,
        _vfs: V,
    ) -> Result<Self> {
        Err(Error)
    }

    /// `rusqlite::Connection::open_in_memory`.
    pub fn open_in_memory() -> Result<Self> {
        Err(Error)
    }

    /// `rusqlite::Connection::open_in_memory_with_flags`.
    pub fn open_in_memory_with_flags(_flags: OpenFlags) -> Result<Self> {
        Err(Error)
    }

    /// `rusqlite::Connection::open_in_memory_with_flags_and_vfs`.
    pub fn open_in_memory_with_flags_and_vfs<V>(_flags: OpenFlags, _vfs: V) -> Result<Self> {
        Err(Error)
    }

    /// `rusqlite::Connection::set_limit` (feature `limits`).
    pub fn set_limit(&self, _limit: limits::Limit, _new_val: i32) -> Result<i32> {
        Err(Error)
    }
}

/// `rusqlite::limits` (feature `limits`).
pub mod limits {
    /// `rusqlite::limits::Limit`.
    #[expect(non_camel_case_types, reason = "the variant name of the real crate")]
    pub enum Limit {
        /// `rusqlite::limits::Limit::SQLITE_LIMIT_ATTACHED`.
        SQLITE_LIMIT_ATTACHED,
    }
}
