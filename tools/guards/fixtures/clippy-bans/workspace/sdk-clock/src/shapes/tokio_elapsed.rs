// SPDX-License-Identifier: AGPL-3.0-only
//! Elapsed on a tokio Instant that no line spells (case 20).

use std::time::Duration;

pub fn plant() {
    let started = tokio::time::sleep(Duration::ZERO).deadline();
    let _ = started.elapsed();
}
