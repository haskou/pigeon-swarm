// SPDX-License-Identifier: AGPL-3.0-only
//! The key files next to the database (ADR 0008 section 2.10): names, formats,
//! the reader's refusals, owner-only mode and the kind-change write order.
//! The crash at every step of a creation, a re-wrap and a kind change is in
//! `key_file_crashes`.
//!
//! These tests are about files and their order, not about keys: the wrapped
//! root keys below are structurally valid wraps (the exact layout
//! `pigeon-crypto` reads) whose sealed part is never opened, so no derivation
//! is needed. The unlock path with real Argon2id and AES-GCM is in
//! `tests/it/database.rs`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod activation_files;
mod cost_policy;
mod creation;
mod creation_and_removal_lock;
mod incomplete_creation;
mod kind_change;
mod kind_change_lock;
mod layout;
mod linked_files;
mod open_database;
mod owner_only_mode;
mod profile_directory;
mod promotion;
mod reader_refusals;
mod staging_database;
mod support;

pub(crate) use support::{
    Keychain, PASSWORD_OF_THE_REAL_CHAIN, create, directory_listing, key_file, key_file_path,
    locator, locator_path, real_key_file_at, wrap_of_kind,
};
