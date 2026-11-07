// SPDX-License-Identifier: AGPL-3.0-only
//! Sleep::deadline with the Instant unspelled (case 17).

use std::time::Duration;

pub fn plant() {
    let _ = tokio::time::sleep(Duration::ZERO).deadline();
}
