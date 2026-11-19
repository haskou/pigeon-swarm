// SPDX-License-Identifier: AGPL-3.0-only
//! The own mailboxes in the `SQLCipher` database (PS-500, ADR 0021 sections
//! 2.1, 2.2 and 2.6): created once per network, loaded back after a restart
//! with working keys, advanced by a compare-and-swap together with the removal
//! of the superseded write key, and every tampered record refused.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod advance;
mod in_memory;
mod in_memory_registration;
mod records;
mod registered_version;
mod support;
mod tampered_records;
