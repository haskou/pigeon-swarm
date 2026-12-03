// SPDX-License-Identifier: AGPL-3.0-only
//! The helpers of the `it` binary: real device state (`test_profile`), network names (`networks`)
//! and the in-memory network. The helpers that name the libp2p adapter are in `pigeon-libp2p-client`,
//! which includes `test_profile` and `networks` by path.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions.
#![allow(clippy::unwrap_used, clippy::expect_used, dead_code)]

pub mod fake_network;
pub mod networks;
pub mod test_profile;

use std::{path::Path, sync::OnceLock};

use pigeon_crypto::local_protection::{RootKey, create_password_only, database_key::DatabaseKey};
use pigeon_store::database::Database;

pub use test_profile::*;

/// The profile root key, derived once per test process: every test device
/// has its own database, but they share one unlock.
pub fn root_key() -> &'static RootKey {
    static ROOT_KEY: OnceLock<RootKey> = OnceLock::new();
    ROOT_KEY.get_or_init(|| {
        root_key_by(|password, environment| {
            #[expect(
                clippy::disallowed_methods,
                reason = "a fixture root key for the integration tests, never a profile"
            )]
            let made = create_password_only(password, environment).unwrap();
            made.0
        })
    })
}

/// The empty database of a [`TestProfile`] at `path`.
pub fn create_database(path: &Path, database_key: &DatabaseKey) -> Database {
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed site: a test profile is a bare database in a temporary directory"
    )]
    let created = Database::create(path, database_key);
    created.unwrap()
}
