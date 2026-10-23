// SPDX-License-Identifier: AGPL-3.0-only
//! Guard fixture: the single place of `pigeon-platform` that may suppress.

// Allowed: the one `SystemTime::now` call site (ADR 0004 section 4).
#[expect(clippy::disallowed_methods, reason = "single call site")]
pub fn read() -> std::time::SystemTime {
    std::time::SystemTime::now()
}

// Violation: the exception covers `disallowed_methods`, not `disallowed_types`.
#[allow(clippy::disallowed_types)]
pub fn wrong_lint() {}
