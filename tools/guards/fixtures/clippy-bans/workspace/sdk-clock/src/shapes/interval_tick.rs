// SPDX-License-Identifier: AGPL-3.0-only
//! Interval::tick (case 18).

use std::time::Duration;

pub async fn plant() {
    tokio::time::interval(Duration::from_secs(1)).tick().await;
}
