// SPDX-License-Identifier: AGPL-3.0-only
//! The controls of the libp2p key bans (`support/key_call_bans.rs`, ADR 0031 section 5.5), a binary
//! of their own: they run clippy, which starts a nested `cargo`, so this binary is in the
//! `nested-cargo` group of `.config/nextest.toml`; and a `*_ui` binary holds compile-fail tests only,
//! because the mutant runs leave those binaries out.

#[path = "support/key_call_bans.rs"]
mod key_call_bans;
