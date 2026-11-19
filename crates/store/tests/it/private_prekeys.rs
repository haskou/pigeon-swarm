// SPDX-License-Identifier: AGPL-3.0-only
//! The sealed private prekeys in the `SQLCipher` database (PS-421, PS-450): they are
//! written once, load back after a restart, are replaced only by a
//! compare-and-swap, and a record that does not open for the device's ids is a
//! store error, not a wrong password.
//!
//! Every key comes from the real chain: `create_password_only` (Argon2id at
//! 256 MiB), `create_database_key`, a real `SQLCipher` file, real libsignal
//! prekeys sealed with AES-256-GCM. No doubles.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod replacement;
mod support;
mod writing;
