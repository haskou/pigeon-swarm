// SPDX-License-Identifier: AGPL-3.0-only
//! The per-device state in the `SQLCipher` database (spec §3.2): the
//! `registration_id` is drawn once and reused by every bundle, and the device
//! authentication key is stored sealed under the root key and loads back.
//!
//! Every key comes from the real chain: `create_password_only` (Argon2id at
//! 256 MiB), `create_database_key`, a real `SQLCipher` file, real libsignal
//! bundles and `XEdDSA` signatures. No doubles.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod concurrent_inserts;
mod lifecycle;
mod store_new;
mod support;
mod typed_signatures;
