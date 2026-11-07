// SPDX-License-Identifier: AGPL-3.0-only
//! The item path of `pigeon_store` that `crates/*/clippy.toml` bans (PS-868).

/// `pigeon_store::database`.
pub mod database {
    use std::io;
    use std::path::Path;

    /// The key of a database.
    pub struct DatabaseKey;

    /// An open database.
    pub struct Database;

    impl Database {
        /// Creates the database file at `path`.
        ///
        /// # Errors
        /// Always.
        pub fn create(_path: &Path, _key: &DatabaseKey) -> io::Result<Self> {
            Err(io::Error::other("a stub makes no database"))
        }
    }
}
