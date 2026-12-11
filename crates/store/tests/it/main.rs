// SPDX-License-Identifier: AGPL-3.0-only
//! The integration tests of `pigeon-store` as one test binary (`it`).
//!
//! Every module is a former `tests/<name>.rs` and keeps that name, so a test is
//! `<name>::<test>` and a nextest filter reads `binary(it) & test(/^<name>::/)`
//! (`.config/nextest.toml`). Building one binary links the crate once instead of
//! once per file. The binary runs only under `cargo nextest` (one process per
//! test): the counter of `mailbox_common` and the key
//! cache of `key_files` are process-wide and are not meant to be shared by two
//! tests of one process.

// The helpers shared by several modules are declared once here and named
// `crate::<helper>` by their users: `shared` holds the memory probe, the clock
// and the real password chain; `file_doubles` is the one forwarding base of the
// `FileSystem` doubles; `test_files` is the one place a test calls a banned file
// mutator, `SQLite` opener or process start.
mod file_doubles;
mod mailbox_common;
mod shared;
mod test_files;

mod batch_sequence;
mod contacts;
mod correspondents;
mod database;
mod device_state;
mod history;
mod key_file_attempts;
mod key_file_barrier_order;
mod key_file_crashes;
mod key_file_kill;
mod key_file_removal;
mod key_file_remove_anyway;
mod key_file_temporaries;
mod key_files;
mod open_cost;
mod outbox;
mod own_mailboxes;
mod own_records;
mod private_prekeys;
mod production_cost;
mod profile_records;
mod public_profiles;
mod received_grants;
mod reserved_names;
mod seen_base_keys;
mod seen_messages;
mod transaction;
mod trust;
