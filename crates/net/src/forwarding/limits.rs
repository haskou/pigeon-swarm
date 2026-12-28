// SPDX-License-Identifier: AGPL-3.0-only
//! The values of member forwarding for one network (ADR 0040 section 3),
//! validated as one type. The numbers in the comments are the rows of its table.

use std::{fmt, time::Duration};

use super::join::JoinLimits;

/// The buffer of a path for each direction (14).
pub const PATH_BUFFER_BYTES: usize = 64 * 1024;

/// The most source prefixes whose daily bytes a forwarder remembers.
pub const DAY_ENTRIES: usize = 4096;

/// The paths of one target and of one link by default (10, 18), on a connection with room
/// for them.
const PATHS_OF_A_CONNECTION: u32 = 4;

/// The part of the paths (9) and of the day (15) that one source prefix has: an eighth.
/// One path has at most the same part of the day (11).
const SHARES: u32 = 8;

const MIB: u64 = 1024 * 1024;
const GIB: u64 = 1024 * MIB;

/// Which kind of network a set of values is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathNetwork {
    /// The public network, where a node proves its work.
    Public,
    /// A private network, where a node holds the network key.
    Private,
}

/// The values as they are given; [`ForwardingLimits::new`] checks them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ForwardingSettings {
    /// The kind of network.
    pub network: PathNetwork,
    /// Paths of the forwarder (8, `--max-forwarded-paths`), 1 to 128.
    pub max_paths: u32,
    /// Paths of the forwarder to one target (10), 1 to 32.
    pub paths_per_target: u32,
    /// Paths of one source prefix to one target (24), 1 to 8.
    pub paths_per_source_and_target: u32,
    /// MiB of one path, both directions together (11), 8 to 1024.
    pub mib_per_path: u32,
    /// Seconds that a path lives (12), 60 to 3600.
    pub path_secs: u32,
    /// Seconds that a path may be idle (13), 10 to 120.
    pub idle_secs: u32,
    /// GiB of the forwarder in 24 hours (15, `--forwarded-gib-per-day`), 1 to
    /// 1024.
    pub gib_per_day: u32,
    /// Requests of one source prefix at once (16), 1 to 64.
    pub request_burst: u32,
    /// Requests of one source prefix a minute (16), 1 to 60.
    pub requests_per_minute: u32,
    /// Paths of one proven requester at the target (17), 1 to 8.
    pub paths_per_requester: u32,
    /// Paths of one link at the target (18), 1 to 32.
    pub paths_per_link: u32,
    /// Links of the target (5), 1 to 8.
    pub links: u32,
    /// Deliveries of one link at once (22), 8 to 256.
    pub delivery_burst: u32,
    /// Deliveries of one link a minute (22), 6 to 600.
    pub deliveries_per_minute: u32,
    /// Seconds for which "not directly reachable" is kept (3), 60 to 3600.
    pub unreachable_secs: u32,
}

impl ForwardingSettings {
    /// The defaults for a kind of network, on a node whose connections hold
    /// `bulk_streams` bulk streams: a path is one of them on each hop.
    #[must_use]
    pub fn of(network: PathNetwork, bulk_streams: u32) -> Self {
        let of_a_connection = PATHS_OF_A_CONNECTION.min(bulk_streams);
        let (max_paths, links) = match network {
            PathNetwork::Public => (16, 3),
            PathNetwork::Private => (4, 8),
        };
        Self {
            network,
            max_paths,
            paths_per_target: of_a_connection,
            paths_per_source_and_target: 1,
            mib_per_path: 64,
            path_secs: 600,
            idle_secs: 30,
            gib_per_day: 10,
            request_burst: 8,
            requests_per_minute: 6,
            paths_per_requester: 2,
            paths_per_link: of_a_connection,
            links,
            delivery_burst: 64,
            deliveries_per_minute: 60,
            unreachable_secs: 600,
        }
    }

    /// Each value with its name, its least and its greatest value, in the order of the
    /// fields.
    const fn ranges(&self) -> [(&'static str, u32, u32, u32); 15] {
        [
            ("--max-forwarded-paths", self.max_paths, 1, 128),
            ("paths_per_target", self.paths_per_target, 1, 32),
            (
                "paths_per_source_and_target",
                self.paths_per_source_and_target,
                1,
                8,
            ),
            ("mib_per_path", self.mib_per_path, 8, 1024),
            ("path_secs", self.path_secs, 60, 3600),
            ("idle_secs", self.idle_secs, 10, 120),
            ("--forwarded-gib-per-day", self.gib_per_day, 1, 1024),
            ("request_burst", self.request_burst, 1, 64),
            ("requests_per_minute", self.requests_per_minute, 1, 60),
            ("paths_per_requester", self.paths_per_requester, 1, 8),
            ("paths_per_link", self.paths_per_link, 1, 32),
            ("links", self.links, 1, 8),
            ("delivery_burst", self.delivery_burst, 8, 256),
            ("deliveries_per_minute", self.deliveries_per_minute, 6, 600),
            ("unreachable_secs", self.unreachable_secs, 60, 3600),
        ]
    }

    /// The bytes of 24 hours.
    fn day_bytes(&self) -> u64 {
        u64::from(self.gib_per_day) * GIB
    }

    /// The bytes of one path.
    fn path_bytes(&self) -> u64 {
        u64::from(self.mib_per_path) * MIB
    }
}

/// Why the values of member forwarding are refused at start-up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForwardingLimitsError {
    /// A value is out of its range.
    OutOfRange {
        /// The option, or the field of [`ForwardingSettings`] that has none.
        setting: &'static str,
        /// The least valid value.
        min: u32,
        /// The greatest valid value.
        max: u32,
    },
    /// More paths over one connection than it holds bulk streams.
    AboveTheStreams {
        /// The field of [`ForwardingSettings`].
        setting: &'static str,
        /// The bulk streams of one connection.
        streams: u32,
    },
    /// One path would carry more than an eighth of the bytes of a day.
    PathAboveTheDay,
}

impl fmt::Display for ForwardingLimitsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OutOfRange { setting, min, max } => {
                write!(f, "{setting} must be {min} to {max}")
            }
            Self::AboveTheStreams { setting, streams } => write!(
                f,
                "{setting} must be at most {streams}, the bulk streams of one connection"
            ),
            Self::PathAboveTheDay => {
                f.write_str("mib_per_path must be at most an eighth of --forwarded-gib-per-day")
            }
        }
    }
}

impl std::error::Error for ForwardingLimitsError {}

/// The checked values of member forwarding in one network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ForwardingLimits {
    settings: ForwardingSettings,
    handshake: Duration,
}

impl ForwardingLimits {
    /// Checks each value, on a node with this handshake timeout, whose
    /// connections hold `bulk_streams` bulk streams.
    ///
    /// # Errors
    /// [`ForwardingLimitsError`] names the first value that is refused: the
    /// ranges in the order of the fields, then the streams, then the day.
    pub fn new(
        settings: ForwardingSettings,
        handshake_timeout: Duration,
        bulk_streams: u32,
    ) -> Result<Self, ForwardingLimitsError> {
        for (setting, value, min, max) in settings.ranges() {
            if !(min..=max).contains(&value) {
                return Err(ForwardingLimitsError::OutOfRange { setting, min, max });
            }
        }
        let of_a_connection = [
            ("paths_per_target", settings.paths_per_target),
            ("paths_per_link", settings.paths_per_link),
        ];
        for (setting, value) in of_a_connection {
            if value > bulk_streams {
                return Err(ForwardingLimitsError::AboveTheStreams {
                    setting,
                    streams: bulk_streams,
                });
            }
        }
        if settings.path_bytes() > settings.day_bytes() / u64::from(SHARES) {
            return Err(ForwardingLimitsError::PathAboveTheDay);
        }
        Ok(Self {
            settings,
            handshake: handshake_timeout,
        })
    }

    /// The values.
    #[must_use]
    pub const fn settings(&self) -> &ForwardingSettings {
        &self.settings
    }

    /// The time for one handshake: the round of direct dials (1), the wait for
    /// the frame of a hop and for the answer to it (7), and the inner handshake
    /// with its opening frames (21).
    #[must_use]
    pub const fn handshake(&self) -> Duration {
        self.handshake
    }

    /// The time for the round of hole punching (2), and for one try with a
    /// forwarder, from its dial to the opening frame (6).
    #[must_use]
    pub const fn two_handshakes(&self) -> Duration {
        self.handshake.saturating_mul(2)
    }

    /// The forwarders that a requester tries for one target (4).
    #[must_use]
    pub const fn forwarders_per_target(&self) -> usize {
        self.settings.links as usize
    }

    /// The paths of one source prefix at the forwarder (9), before the levels.
    #[must_use]
    pub fn paths_per_source(&self) -> u32 {
        (self.settings.max_paths / SHARES).max(1)
    }

    /// What the forwarder lets one path use.
    #[must_use]
    pub fn of_a_path(&self) -> JoinLimits {
        JoinLimits {
            bytes: self.settings.path_bytes(),
            life: Duration::from_secs(self.settings.path_secs.into()),
            idle: Duration::from_secs(self.settings.idle_secs.into()),
        }
    }

    /// The bytes of the forwarder in 24 hours (15).
    #[must_use]
    pub fn day_bytes(&self) -> u64 {
        self.settings.day_bytes()
    }

    /// The part of [`Self::day_bytes`] for one source prefix, before the levels.
    #[must_use]
    pub fn day_bytes_per_source(&self) -> u64 {
        self.settings.day_bytes() / u64::from(SHARES)
    }

    /// The paths of a target over all its links (19).
    #[must_use]
    pub const fn paths_at_the_target(&self) -> u32 {
        self.settings.paths_per_link * self.settings.links
    }

    /// The paths of one link that only listed peers get (25), on a node that
    /// lists peers or lists none.
    #[must_use]
    pub fn kept_for_listed(&self, lists_peers: bool) -> u32 {
        u32::from(lists_peers && self.settings.paths_per_link > 1)
    }

    /// For how long "not directly reachable" is kept (3).
    #[must_use]
    pub fn unreachable_for(&self) -> Duration {
        Duration::from_secs(self.settings.unreachable_secs.into())
    }
}
