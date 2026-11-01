// SPDX-License-Identifier: AGPL-3.0-only
//! The flag of the write check of `/pigeon/mailbox/1` (ADR 0021 sections 2.5
//! and 2.8, card PS-497): `--put-replay-window-secs`.

use std::sync::LazyLock;

use clap::{Arg, ArgMatches, value_parser};

use super::{
    builder::{ExtractError, option, required},
    id,
};
use crate::mailbox_v1::replay::{DEFAULT_REPLAY_WINDOW_SECS, ReplayWindow, ReplayWindowError};

/// The default of `--put-replay-window-secs`, as `clap` takes it: text that
/// lives for the whole program. One source of truth: the constant of the
/// replay window.
static DEFAULT_REPLAY_WINDOW_SECS_TEXT: LazyLock<String> =
    LazyLock::new(|| DEFAULT_REPLAY_WINDOW_SECS.to_string());

/// The raw flag; [`WriteArgs::replay_window`] validates it.
#[derive(Clone, Debug)]
pub struct WriteArgs {
    /// Seconds a `Put` timestamp may differ from this node's clock (user
    /// decision 2026-10-24, ADR 0021 Q2: 300). A timestamp further ahead is
    /// refused everywhere; one further behind is refused unless the request
    /// comes from a node with replica treatment. 1 to 300.
    pub put_replay_window_secs: u64,
}

impl WriteArgs {
    /// The argument of this flag.
    pub(super) fn arguments() -> [Arg; 1] {
        [option(
            id::PUT_REPLAY_WINDOW_SECS,
            "put-replay-window-secs",
            "PUT_REPLAY_WINDOW_SECS",
            "PIGEON_PUT_REPLAY_WINDOW_SECS",
            "Seconds a `Put` timestamp may differ from this node's clock (user decision \
             2026-10-24, ADR 0021 Q2: 300). A timestamp further ahead is refused everywhere; \
             one further behind is refused unless the request comes from a node with replica \
             treatment. 1 to 300",
        )
        .value_parser(value_parser!(u64))
        .default_value(DEFAULT_REPLAY_WINDOW_SECS_TEXT.as_str())]
    }

    /// Reads the flag out of the matches of [`Self::arguments`].
    pub(super) fn from_matches(matches: &mut ArgMatches) -> Result<Self, ExtractError> {
        Ok(Self {
            put_replay_window_secs: required::<u64>(matches, id::PUT_REPLAY_WINDOW_SECS)?,
        })
    }

    /// The replay window, validated.
    ///
    /// # Errors
    /// [`ReplayWindowError`] when it is outside 1 to 300 seconds.
    pub fn replay_window(&self) -> Result<ReplayWindow, ReplayWindowError> {
        ReplayWindow::from_secs(self.put_replay_window_secs)
    }
}
