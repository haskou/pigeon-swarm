// SPDX-License-Identifier: AGPL-3.0-only
//! The flag of the write check of `/pigeon/mailbox/1` (ADR 0021 sections 2.5
//! and 2.8, card PS-497): `--put-replay-window-secs`.

use clap::Args;

use crate::mailbox_v1::replay::{DEFAULT_REPLAY_WINDOW_SECS, ReplayWindow, ReplayWindowError};

/// The raw flag; [`WriteArgs::replay_window`] validates it.
#[derive(Args, Clone, Debug)]
pub struct WriteArgs {
    /// Seconds a `Put` timestamp may differ from this node's clock (user
    /// decision 2026-10-24, ADR 0021 Q2: 300). A timestamp further ahead is
    /// refused everywhere; one further behind is refused unless the request
    /// comes from a node with replica treatment. 1 to 300.
    #[arg(
        long,
        env = "PIGEON_PUT_REPLAY_WINDOW_SECS",
        default_value_t = DEFAULT_REPLAY_WINDOW_SECS
    )]
    pub put_replay_window_secs: u64,
}

impl WriteArgs {
    /// The replay window, validated.
    ///
    /// # Errors
    /// [`ReplayWindowError`] when it is outside 1 to 300 seconds.
    pub fn replay_window(&self) -> Result<ReplayWindow, ReplayWindowError> {
        ReplayWindow::from_secs(self.put_replay_window_secs)
    }
}
