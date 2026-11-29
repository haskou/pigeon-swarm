// SPDX-License-Identifier: AGPL-3.0-only
//! The integration tests of `pigeon-proto` as one test binary (`it`).
//!
//! Every module is a former `tests/<name>.rs` and keeps that name, so a test is
//! `<name>::<test>` and a nextest filter reads `binary(it) & test(/^<name>::/)`
//! (`.config/nextest.toml`). Building one binary links the crate once instead of
//! once per file. The modules read frozen vectors only and share no process-wide
//! state; the binary is still run under `cargo nextest`, like every merged binary
//! of the workspace.
//!
//! The vector files and their oracle scripts stay in `tests/vectors/` (the oracle
//! scripts and the byte-identical copies in `pigeon-crypto` name them there), so
//! the modules read them through `vector_files` below.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup is a test
// failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

/// The frozen vector files, read at compile time. They are named here and only
/// here, so this file holds the one relative include of the binary (a scan of the sources
/// for such includes finds it once); the modules use
/// `crate::vector_files::<NAME>`. The files stay in `tests/vectors` because the
/// oracle scripts and the byte-identical copies in `pigeon-crypto` name them there.
mod vector_files {
    /// `tests/vectors/directory.txt`.
    pub const DIRECTORY: &str = include_str!("../vectors/directory.txt");
    /// `tests/vectors/identity_records.txt`.
    pub const IDENTITY_RECORDS: &str = include_str!("../vectors/identity_records.txt");
}

mod device_list_checkpoint;
mod directory_vectors;
mod identity_records_extras;
mod identity_records_vectors;
