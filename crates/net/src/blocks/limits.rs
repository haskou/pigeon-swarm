// SPDX-License-Identifier: AGPL-3.0-only
//! What one download asks for at once, and when it stops asking (ADR 0009
//! section 2.9).

use std::{fmt, time::Duration};

use pigeon_proto::block_protocol::MAX_RANGE_BLOCKS;

use super::timeouts::{AnswerTimeouts, is_from_to};

/// The values of a download, not checked yet. The default is the one of ADR 0009
/// section 2.9.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DownloadSettings {
    /// The blocks of one range, 1 to 64. Large blocks make a range shorter: it
    /// never has more than 4 MiB.
    pub range_blocks: u8,
    /// The connections to one replica that are used, 1 or 2.
    pub connections_per_replica: usize,
    /// The streams of the download to all replicas, 1 to 64.
    pub streams_in_all: usize,
    /// The failed tries in a row that put a replica out, 1 to 10.
    pub retry_limit: u32,
    /// How long a replica gets no new stream after a failed try, 1 to 60 seconds.
    pub retry_pause: Duration,
    /// The time without any block after which the download gives up, 100 to 600
    /// seconds and above the wait for a block.
    pub give_up_after: Duration,
    /// How long an answer may take.
    pub timeouts: AnswerTimeouts,
}

impl Default for DownloadSettings {
    fn default() -> Self {
        Self {
            range_blocks: 16,
            connections_per_replica: 1,
            streams_in_all: 12,
            retry_limit: 3,
            retry_pause: Duration::from_secs(10),
            give_up_after: Duration::from_secs(120),
            timeouts: AnswerTimeouts::default(),
        }
    }
}

/// Which value of a download is out of its range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DownloadLimitsError {
    /// The blocks of a range are not 1 to 64.
    RangeBlocks,
    /// The connections to one replica are not 1 or 2.
    ConnectionsPerReplica,
    /// The streams of a download are not 1 to 64.
    StreamsInAll,
    /// The failed tries in a row are not 1 to 10.
    RetryLimit,
    /// The pause after a failed try is not 1 to 60 seconds.
    RetryPause,
    /// The time to give up is not 100 to 600 seconds.
    GiveUpAfter,
    /// The wait for a block is not below the time to give up.
    BlockTimeout,
}

impl fmt::Display for DownloadLimitsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::RangeBlocks => "the blocks of one range are not 1 to 64",
            Self::ConnectionsPerReplica => "the connections to one node are not 1 or 2",
            Self::StreamsInAll => "the streams of one download are not 1 to 64",
            Self::RetryLimit => "the failed tries in a row are not 1 to 10",
            Self::RetryPause => "the pause after a failed try is not 1 to 60 seconds",
            Self::GiveUpAfter => "the time to give up is not 100 to 600 seconds",
            Self::BlockTimeout => "the wait for a block is not below the time to give up",
        })
    }
}

impl std::error::Error for DownloadLimitsError {}

/// The checked values of a download. A value of this type is always inside the
/// ranges of ADR 0009 section 2.9.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DownloadLimits(DownloadSettings);

impl DownloadLimits {
    /// The limits with these values.
    ///
    /// # Errors
    /// [`DownloadLimitsError`] names the first value that is out of its range.
    pub const fn new(settings: DownloadSettings) -> Result<Self, DownloadLimitsError> {
        if !matches!(settings.range_blocks, 1..=MAX_RANGE_BLOCKS) {
            return Err(DownloadLimitsError::RangeBlocks);
        }
        if !matches!(settings.connections_per_replica, 1..=2) {
            return Err(DownloadLimitsError::ConnectionsPerReplica);
        }
        if !matches!(settings.streams_in_all, 1..=64) {
            return Err(DownloadLimitsError::StreamsInAll);
        }
        if !matches!(settings.retry_limit, 1..=10) {
            return Err(DownloadLimitsError::RetryLimit);
        }
        if !is_from_to(settings.retry_pause, 1, 60) {
            return Err(DownloadLimitsError::RetryPause);
        }
        if !is_from_to(settings.give_up_after, 100, 600) {
            return Err(DownloadLimitsError::GiveUpAfter);
        }
        if settings.timeouts.block().as_nanos() >= settings.give_up_after.as_nanos() {
            return Err(DownloadLimitsError::BlockTimeout);
        }
        Ok(Self(settings))
    }

    /// The values.
    #[must_use]
    pub const fn settings(&self) -> &DownloadSettings {
        &self.0
    }
}
