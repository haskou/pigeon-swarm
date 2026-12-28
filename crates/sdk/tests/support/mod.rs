// SPDX-License-Identifier: AGPL-3.0-only
//! The helpers of the `it` binary: real device state (`test_profile`), network names (`networks`)
//! and the in-memory network. The helpers that name the libp2p adapter are in `pigeon-libp2p-client`,
//! which includes `test_profile` and `networks` by path.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions.
#![allow(clippy::unwrap_used, clippy::expect_used, dead_code)]

pub mod fake_network;
pub mod networks;
#[path = "../../src/test_support/read_limit.rs"]
mod read_limit;
pub mod test_profile;

pub use test_profile::*;
