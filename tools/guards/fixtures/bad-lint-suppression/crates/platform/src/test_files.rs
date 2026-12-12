// SPDX-License-Identifier: AGPL-3.0-only
//! Guard fixture: no file of `pigeon-platform` has a row in the suppression list.

// Violation: the file has no row, so even this expectation is refused.
#[expect(clippy::disallowed_methods, reason = "single call site")]
pub fn read() -> std::time::SystemTime {
    std::time::SystemTime::now()
}

// Violation: no lint is allowed in this file.
#[allow(clippy::disallowed_types)]
pub fn wrong_lint() {}

// Violation: a group is never allowed.
#[allow(clippy::all)]
pub fn everything() {}
