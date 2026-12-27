// SPDX-License-Identifier: AGPL-3.0-only
//! The limits of bulk streams and their ranges (ADR 0009 section 2.8).

use std::{fmt, ops::RangeInclusive, time::Duration};

/// The most bulk streams of one connection, in each direction.
const MOST_PER_CONNECTION: usize = 99;

/// The bulk streams of one connection where its request streams allow them.
const DEFAULT_PER_CONNECTION: usize = 4;

/// The most accepted bulk streams of a behaviour.
const MOST_IN_ALL: usize = 65_536;

/// The connections that a node dials itself: the 8 links of a private network
/// or the 3 public ones, rounded up.
const DIALED_CONNECTIONS: usize = 10;

const STALL_TIMEOUTS: RangeInclusive<Duration> = Duration::from_secs(10)..=Duration::from_secs(120);

const DEFAULT_STALL_TIMEOUT: Duration = Duration::from_secs(30);

/// How many bulk streams a behaviour holds, and for how long without progress.
/// A value of this type is always inside the ranges of ADR 0009 section 2.8.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BulkLimits {
    per_connection: usize,
    in_all: usize,
    stall_timeout: Duration,
}

/// Which limit is out of its range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BulkLimitsError {
    /// The places of one connection are not 1 to 99, or are above the request
    /// streams that a connection may have.
    PerConnection,
    /// The places of the behaviour are below those of one connection, or above
    /// 65 536.
    InAll,
    /// The stall timeout is not 10 to 120 seconds.
    StallTimeout,
}

impl fmt::Display for BulkLimitsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::PerConnection => {
                "the bulk streams of one connection are not 1 to 99, or are above its request streams"
            }
            Self::InAll => {
                "the bulk streams in all are below those of one connection, or above 65536"
            }
            Self::StallTimeout => "the stall timeout of a bulk stream is not 10 to 120 seconds",
        })
    }
}

impl std::error::Error for BulkLimitsError {}

impl BulkLimits {
    /// Limits of `per_connection` streams for one connection in each direction,
    /// `in_all` accepted streams and `stall_timeout` without progress, under a
    /// cap of `max_streams_per_connection` request streams.
    ///
    /// # Errors
    /// [`BulkLimitsError`] names the first value that is out of its range.
    pub fn new(
        per_connection: usize,
        in_all: usize,
        stall_timeout: Duration,
        max_streams_per_connection: usize,
    ) -> Result<Self, BulkLimitsError> {
        let most = MOST_PER_CONNECTION.min(max_streams_per_connection);
        if !(1..=most).contains(&per_connection) {
            return Err(BulkLimitsError::PerConnection);
        }
        if !(per_connection..=MOST_IN_ALL).contains(&in_all) {
            return Err(BulkLimitsError::InAll);
        }
        if !STALL_TIMEOUTS.contains(&stall_timeout) {
            return Err(BulkLimitsError::StallTimeout);
        }
        Ok(Self {
            per_connection,
            in_all,
            stall_timeout,
        })
    }

    /// The default limits of a node: 4 streams for one connection, or as many as
    /// its request streams, and that number for each connection the node may
    /// have, so that few connections cannot starve the others. The node admits
    /// `incoming_connections`, with `max_streams_per_connection` request streams
    /// on each.
    ///
    /// # Errors
    /// [`BulkLimitsError::InAll`] for a node with so many connections that the
    /// derived total is above its range, [`BulkLimitsError::PerConnection`] for
    /// a cap of no request stream.
    pub fn for_node(
        incoming_connections: usize,
        max_streams_per_connection: usize,
    ) -> Result<Self, BulkLimitsError> {
        let per_connection = DEFAULT_PER_CONNECTION.min(max_streams_per_connection);
        // Saturated, the total is far above its range and is refused.
        let in_all = incoming_connections
            .saturating_add(DIALED_CONNECTIONS)
            .saturating_mul(per_connection);
        Self::new(
            per_connection,
            in_all,
            DEFAULT_STALL_TIMEOUT,
            max_streams_per_connection,
        )
    }

    /// The bulk streams that one connection holds, in each direction.
    #[must_use]
    pub const fn per_connection(&self) -> usize {
        self.per_connection
    }

    /// The inbound bulk streams that the behaviour holds accepted, over all its
    /// connections.
    #[must_use]
    pub const fn in_all(&self) -> usize {
        self.in_all
    }

    /// The time without a finished unit after which a stream ends.
    #[must_use]
    pub const fn stall_timeout(&self) -> Duration {
        self.stall_timeout
    }
}
