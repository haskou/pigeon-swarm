// SPDX-License-Identifier: AGPL-3.0-only
//! The received write grants in the `SQLCipher` database (ADR 0021
//! section 2.5): stored per sender device and network, replaced only by a higher
//! registration version of the same mailbox, loaded back after a restart with a
//! working key, every tampered record refused, and whether a grant of any device of
//! an account is held.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod account_grants;
mod offered_keys;
mod storage;
mod support;
mod tampered_records;
