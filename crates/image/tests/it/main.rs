// SPDX-License-Identifier: AGPL-3.0-only
//! The integration tests of `pigeon-image` as one test binary (`it`).
//!
//! Every module is a former `tests/<name>.rs` and keeps that name, so a test is
//! `<name>::<test>` and a nextest filter reads `binary(it) & test(/^<name>::/)`
//! (`.config/nextest.toml`). Building one binary links the crate once instead of
//! once per file. The modules build their WebP inputs from known bytes and share
//! no process-wide state; the binary is still run under `cargo nextest`, like
//! every merged binary of the workspace.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup is a test
// failure, so panicking is the right behaviour here. The root allow also covers
// `support`, which every module of the old binaries allowed on its own.
#![allow(clippy::unwrap_used, clippy::expect_used)]

// The builders shared by the three modules are declared once here and named
// `crate::support` by their users.
mod support;

mod webp_received_decode;
mod webp_received_properties;
mod webp_received_validator;
