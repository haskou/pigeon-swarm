// SPDX-License-Identifier: AGPL-3.0-only
//! The function passed as a value (case 12).

pub fn plant() {
    let read = std::time::Instant::now;
    let _ = read();
}
