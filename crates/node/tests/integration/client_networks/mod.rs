// SPDX-License-Identifier: AGPL-3.0-only
//! The networks of a node as its clients reach them (ADR 0038), behind real nodes
//! over libp2p, with real records, keys and proofs.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod access;
mod damage;
mod isolation;
mod locked_files;
mod members;
mod open_network;
mod owner_commands;
mod refusal_time;
mod refusals;
mod requests;
mod shares;
mod start_count;
mod start_states;
pub mod support;
