// SPDX-License-Identifier: AGPL-3.0-only
//! Async_io::Timer (case 24).

use std::time::Duration;

pub fn plant() {
    let _ = async_io::Timer::after(Duration::ZERO);
}
