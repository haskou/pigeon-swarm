// SPDX-License-Identifier: AGPL-3.0-only
//! Guard fixture: the test file helpers, a file of `pigeon-platform` that holds
//! no suppression.

pub fn read() -> std::time::SystemTime {
    std::time::SystemTime::now()
}
