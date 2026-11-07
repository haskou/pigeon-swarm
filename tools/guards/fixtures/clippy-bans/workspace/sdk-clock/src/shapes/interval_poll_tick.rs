// SPDX-License-Identifier: AGPL-3.0-only
//! Interval::poll_tick (case 19).

use std::task::Context;
use std::time::Duration;

pub fn plant(context: &mut Context<'_>) {
    let mut interval = tokio::time::interval(Duration::from_secs(1));
    let _ = interval.poll_tick(context);
}
