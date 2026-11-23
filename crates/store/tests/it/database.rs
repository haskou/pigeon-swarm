// SPDX-License-Identifier: AGPL-3.0-only
//! The `SQLCipher` database with real keys (PS-021 criteria 3, 4 and 5).
//!
//! Every key here comes from the real chain: `create_password_only` (Argon2id
//! at the test cost of ADR 0002 section 2.3, AES-256-GCM) then `create_database_key`. The "deleted secrets
//! cannot be recovered" oracle decrypts every page of the file with the
//! `openssl` command of the `./dev` image, independently of `SQLCipher`
//! (producer decision D1 on PS-021), and its negative control shows the same
//! oracle does find the secret when `secure_delete` is off.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod create;
mod live_t1_profile;
mod locator_removal;
mod page_authentication;
mod sqlcipher;
mod stray_t1_locator;
pub(crate) mod support;
