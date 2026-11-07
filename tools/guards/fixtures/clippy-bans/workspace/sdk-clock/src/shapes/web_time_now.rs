// SPDX-License-Identifier: AGPL-3.0-only
//! Web_time::Instant::now is the std Instant on a native target (case 25).

pub fn plant() {
    let _ = web_time::Instant::now();
}
