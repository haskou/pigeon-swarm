// SPDX-License-Identifier: AGPL-3.0-only
//! The records a profile published about itself in the `SQLCipher` database:
//! the exact bytes load back after a restart, a higher version
//! replaces them in one compare-and-swap, and other bytes at a stored version
//! (a second signature of one version), a lower version, a stale read or an
//! edited stored value cannot.
//!
//! The database and its keys are real (Argon2id at 256 MiB, a `SQLCipher`
//! file). The signed record bytes are opaque to the store, which verifies
//! nothing, so the tests use plain bytes for them; the verification of real
//! signed records is in `pigeon-sdk`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod confirmation_mark;
mod offered_key;
mod own_handle;
mod support;
mod versions;

// The own-device notice records (ADR 0027) share this binary's real
// profile database and its nextest group.
pub(crate) mod own_device_notices;
