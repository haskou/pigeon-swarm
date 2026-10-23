// SPDX-License-Identifier: AGPL-3.0-only
//! Guard fixture: `SystemClock` is the single `SystemTime::now` call site
//! (ADR 0004 section 4).

#[expect(clippy::disallowed_methods, reason = "single call site")]
pub fn read() -> std::time::SystemTime {
    std::time::SystemTime::now()
}
