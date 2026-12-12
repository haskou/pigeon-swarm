// SPDX-License-Identifier: AGPL-3.0-only
//! Guard fixture: the single place of `pigeon-platform` that may suppress.

// Allowed: the file has a row in the suppression list.
#[expect(clippy::disallowed_methods, reason = "single call site")]
pub fn read() -> std::time::SystemTime {
    std::time::SystemTime::now()
}

// Violation: the exception covers `disallowed_methods`, not `disallowed_types`.
#[allow(clippy::disallowed_types)]
pub fn wrong_lint() {}

// Violation: a group is never allowed, not even in a file that has a row.
#[allow(clippy::all)]
pub fn everything() {}
