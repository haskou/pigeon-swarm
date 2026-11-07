// SPDX-License-Identifier: AGPL-3.0-only
//! Tokio Instant::now (case 16).

pub fn plant() {
    let _ = tokio::time::Instant::now();
}
