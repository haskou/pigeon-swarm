// SPDX-License-Identifier: AGPL-3.0-only
//! Guard fixture: the one module that builds the Argon2 hasher.

// Allowed: the whole point of the exception (ADR 0002 section 2.4).
#[allow(clippy::disallowed_types)]
pub struct Hasher;

// Violation: the methods stay forbidden in kdf too (ADR 0002 section 2.4).
#[expect(clippy::disallowed_methods, reason = "fills its own matrix")]
pub fn fill() {}

// Violation: a group is never allowed, not even here.
#[allow(clippy::all)]
pub fn everything() {}
