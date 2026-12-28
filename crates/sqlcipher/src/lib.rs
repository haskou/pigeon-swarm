// SPDX-License-Identifier: AGPL-3.0-only
//! The `SQLCipher` backend of `pigeon-store` (spec section 3.3, ADR 0002
//! section 2.11.1, ADR 0028 section 2.1): every SQL statement of the store,
//! its schema and its fixed policy, below the record backend trait that
//! `pigeon-store` keeps with the tags, the sum and the rules above it.
//!
//! [`SqlCipherBackend::connect`] is the one way to a connection. It opens the
//! file through the private module `limited`, whose two openers set the limit
//! of attached databases to 0 before any SQL text (spec section 3.15.7), so no
//! statement attaches, vacuums into or exports to another file. The public API
//! names no item of the `SQLite` driver: no connection, no statement, no
//! driver error, and no SQL text is taken from a caller.
//!
//! Process exit: `SQLCipher` registers `atexit(sqlcipher_atexit)` and a
//! `.fini_array` entry, and both run `sqlcipher_extra_shutdown`, which frees
//! its crypto provider, its private heap and its mutexes; the `OpenSSL` it
//! links registers `atexit(OPENSSL_cleanup)`. Both run beside every thread
//! that still lives when `main` returns or `std::process::exit` is called, and
//! a thread inside a keyed write then faults. So every thread that opened or
//! used a connection of this crate is joined before `main` returns
//! (`JoinHandle::join`, the drop of its tokio runtime, or
//! `Handle::close().await` of `pigeon-sdk`), and no root calls
//! `std::process::exit` while such a thread lives (ADR 0028 section 2.9,
//! "Shutdown and drop order", with the table of the roots).
//!
//! The exit handler of `OpenSSL` is never switched off: no
//! `OPENSSL_INIT_NO_ATEXIT`, no `no-atexit` build and no early
//! `openssl_sys::init()`. `SQLCipher` would then write pages under a wrong key
//! at a process end, and the database could not be opened again; `deny.toml`
//! lets only `libsqlite3-sys` depend on `openssl-sys` (same section).

mod backend;
mod checked;
mod error;
mod limited;
mod policy;
mod rows;

#[cfg(test)]
mod test_fixture;
#[cfg(any(test, feature = "test-support"))]
mod test_hooks;

pub use self::backend::{SqlCipherBackend, Tables};
pub use self::error::BackendError;
pub use self::rows::{RawHead, RawRow, SetScan, TAG_LEN};
#[cfg(any(test, feature = "test-support"))]
pub use self::test_hooks::{
    PAGE_SIZE, TestValue, UnkeyedConnection, failed_copy_for_a_test, open_unkeyed_for_a_test,
};
