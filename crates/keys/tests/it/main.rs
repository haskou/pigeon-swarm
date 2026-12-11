// SPDX-License-Identifier: AGPL-3.0-only
//! The integration tests of the adapter, in one binary: every test binary that
//! loads the crate is a unit of its own for the clippy ban list
//! (`tools/guards/clippy-bans.toml`), with its own `[[unreachable]]` rows.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach them: a failed setup is a test failure.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod canonical_entries;
mod keys_digest;

// The adapter's one reviewed test generator and the public-API parts of its
// real session of two parties: the same files its unit tests use.
#[path = "../../src/session_parts.rs"]
#[expect(
    dead_code,
    reason = "the shared session parts of the unit tests: this test reads only the first message"
)]
mod session_parts;
#[path = "../../src/test_rng.rs"]
mod test_rng;
