// SPDX-License-Identifier: AGPL-3.0-only
//! Guard fixture: the test file helpers, a file of `pigeon-platform` with a
//! row in the suppression list.

#[expect(clippy::disallowed_methods, reason = "single call site")]
pub fn read() -> std::time::SystemTime {
    std::time::SystemTime::now()
}
