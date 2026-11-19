// SPDX-License-Identifier: AGPL-3.0-only
//! The received write grants in the `SQLCipher` database (PS-500, ADR 0021
//! section 2.5): stored per sender device and network, replaced only by a higher
//! registration version of the same mailbox, loaded back after a restart with a
//! working key, and every tampered record refused.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod offered_keys;
mod storage;
mod support;
mod tampered_records;
