// SPDX-License-Identifier: AGPL-3.0-only
//! The one clock read, as a `let` statement.

use std::time::SystemTime;

/// Reads the clock.
#[cfg(not(target_arch = "wasm32"))]
pub fn read_system_time() -> SystemTime {
    #[expect(
        clippy::disallowed_methods,
        reason = "the single allowed clock call site"
    )]
    let now = SystemTime::now();
    now
}
