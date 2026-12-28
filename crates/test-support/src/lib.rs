// SPDX-License-Identifier: AGPL-3.0-only
//! Helpers for the tests of other members, kept in one dev-only leaf crate.
//!
//! A member bans the file mutators, file reads and process starts that a test needs
//! in its `clippy.toml`, because its product code must never call them. A test calls
//! them through this crate, whose lint configuration has no such ban, so no test
//! file of a member carries a lint suppression for them. The crate depends on
//! nothing and no member names it outside `[dev-dependencies]` (ADR 0004
//! section 9), so no product build contains it. [`child_test`] runs one test
//! of the calling binary again in a child process; [`trybuild`] holds the
//! error-code rule of the compile-fail harnesses; [`login_keychain`] holds the
//! rule that keeps a test out of the login keychain of a person;
//! [`argon2_fault`] builds the planted fault of the start-up self-test.

pub mod argon2_fault;
pub mod child_test;
pub mod files;
pub mod login_keychain;
pub mod trybuild;
