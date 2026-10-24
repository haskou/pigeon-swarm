// SPDX-License-Identifier: AGPL-3.0-only
//! Encrypted local storage (spec §2.1, §3.3): native `SQLCipher` today; the
//! web encrypted `IndexedDB` adapter comes with ADR 0005 gate G4.
//!
//! - [`database`]: the `SQLCipher` database, opened with the
//!   `pigeon_crypto::local_protection::database_key::DatabaseKey` and the fixed
//!   pragma policy of PS-021 (memory security, secure delete, rollback journal,
//!   temporary data in memory, no `SQLCipher` log). All local state lives here
//!   (spec §3.3 "Everything in `SQLCipher`").
//! - [`key_files`]: the files next to the database that are needed to open it
//!   and therefore cannot be inside it: `<db>.rootkey` (the wrapped root key and
//!   the wrapped database key) and one `<db>.locator-<kind hex>` per factor kind
//!   (ADR 0008 section 2.10), with the re-wrap write order of that section.
//! - [`device_state`]: what one device keeps inside the database (spec §3.2):
//!   its `registration_id`, drawn once, and its device authentication key,
//!   sealed under the root key.
//!
//! This crate names no cryptographic library: keys and wraps come from
//! `pigeon-crypto`, file durability from `pigeon-platform`.

pub mod database;
pub mod device_state;
pub mod error;
pub mod key_files;
