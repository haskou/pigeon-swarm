// SPDX-License-Identifier: AGPL-3.0-only
//! The flags of the port range, `--port-range-start` and `--port-range-end`
//! (networks design section 4.2.2), validated at start-up by
//! [`Config::validate`].
//!
//! A listen address with port 0 takes its port from this range, through the
//! port registry (`crate::port_registry`). An explicit port is registered as
//! given, inside the range or outside it.

use std::{ops::RangeInclusive, sync::LazyLock};

use clap::{Arg, ArgMatches, value_parser};

use crate::flag_range::{OutOfRange, in_range};

use super::{
    Config,
    builder::{ExtractError, option, required},
    id,
};

/// The lowest valid port of the range. The node image runs as a user that
/// cannot bind a port below 1024.
pub const LOWEST_PORT: u32 = 1_024;
/// The highest valid port of the range: the largest port number.
pub const HIGHEST_PORT: u32 = 65_535;
/// Valid `--port-range-start` and `--port-range-end`.
pub const PORT_BOUNDS: RangeInclusive<u32> = LOWEST_PORT..=HIGHEST_PORT;
/// The default `--port-range-start`. The default range, 29169 to 29998
/// (830 ports, the same numbers for TCP and UDP), is the largest block below
/// 32768 with no IANA assignment. It lies outside the default ephemeral range
/// of Linux (32768 to 60999) and the IANA dynamic range (49152 to 65535), so
/// an outgoing connection does not take a port of it, and it holds the 64
/// private networks of one identity, the public instance and the client
/// endpoint.
pub const DEFAULT_PORT_RANGE_START: u32 = 29_169;
/// The default `--port-range-end`.
pub const DEFAULT_PORT_RANGE_END: u32 = 29_998;

/// The default of a flag as `clap` takes it: text that lives for the whole
/// program. One source of truth: the constants above.
static DEFAULT_START_TEXT: LazyLock<String> =
    LazyLock::new(|| DEFAULT_PORT_RANGE_START.to_string());
static DEFAULT_END_TEXT: LazyLock<String> = LazyLock::new(|| DEFAULT_PORT_RANGE_END.to_string());

/// Why the port range is refused at start-up. The text names the flag, so the
/// node can print it as the reason it does not start.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PortRangeError {
    /// A bound is outside 1024 to 65535 (0 included).
    #[error("{flag} must be {min} to {max}")]
    OutOfRange {
        /// The flag that is out of range.
        flag: &'static str,
        /// The least valid value.
        min: u32,
        /// The greatest valid value.
        max: u32,
    },
    /// The start is above the end: no port would be left to hand out.
    #[error("--port-range-start ({start}) must not be above --port-range-end ({end})")]
    StartAboveEnd {
        /// The start that was given.
        start: u32,
        /// The end that was given.
        end: u32,
    },
}

impl From<OutOfRange> for PortRangeError {
    fn from(refused: OutOfRange) -> Self {
        Self::OutOfRange {
            flag: refused.flag,
            min: refused.min,
            max: refused.max,
        }
    }
}

/// The validated range of ports that automatic allocation takes from: both
/// ends inside 1024 to 65535, the start not above the end.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PortRange {
    start: u16,
    end: u16,
}

impl PortRange {
    /// Validates the two ends.
    ///
    /// # Errors
    /// [`PortRangeError`] naming the flag that is out of range, or the pair
    /// whose start is above its end.
    pub fn new(start: u32, end: u32) -> Result<Self, PortRangeError> {
        let first = in_range("--port-range-start", start, &PORT_BOUNDS)?;
        let last = in_range("--port-range-end", end, &PORT_BOUNDS)?;
        match (u16::try_from(first), u16::try_from(last)) {
            (Ok(start), Ok(end)) if start <= end => Ok(Self { start, end }),
            _ => Err(PortRangeError::StartAboveEnd {
                start: first,
                end: last,
            }),
        }
    }

    /// The first port of the range.
    #[must_use]
    pub const fn start(&self) -> u16 {
        self.start
    }

    /// The last port of the range, which is part of it.
    #[must_use]
    pub const fn end(&self) -> u16 {
        self.end
    }
}

/// The raw flags; [`Config::port_range`] validates them.
#[derive(Clone, Debug)]
pub struct PortRangeArgs {
    /// First port that automatic allocation hands out (networks design section
    /// 4.2.2). 1024 to 65535, not above `--port-range-end`.
    pub port_range_start: u32,

    /// Last port that automatic allocation hands out. 1024 to 65535, not below
    /// `--port-range-start`.
    pub port_range_end: u32,
}

impl PortRangeArgs {
    /// The arguments of these flags, in the order of the help.
    pub(super) fn arguments() -> [Arg; 2] {
        [
            option(
                id::PORT_RANGE_START,
                "port-range-start",
                "PORT_RANGE_START",
                "PIGEON_PORT_RANGE_START",
                "First port that automatic allocation hands out: a listen address with port 0 \
                 takes its port from the range. 1024 to 65535, not above `--port-range-end`",
            )
            .value_parser(value_parser!(u32))
            .default_value(DEFAULT_START_TEXT.as_str()),
            option(
                id::PORT_RANGE_END,
                "port-range-end",
                "PORT_RANGE_END",
                "PIGEON_PORT_RANGE_END",
                "Last port that automatic allocation hands out. 1024 to 65535, not below \
                 `--port-range-start`",
            )
            .value_parser(value_parser!(u32))
            .default_value(DEFAULT_END_TEXT.as_str()),
        ]
    }

    /// Reads the flags out of the matches of [`Self::arguments`].
    pub(super) fn from_matches(matches: &mut ArgMatches) -> Result<Self, ExtractError> {
        Ok(Self {
            port_range_start: required::<u32>(matches, id::PORT_RANGE_START)?,
            port_range_end: required::<u32>(matches, id::PORT_RANGE_END)?,
        })
    }
}

impl Config {
    /// The range of ports that automatic allocation takes from, validated.
    ///
    /// # Errors
    /// [`PortRangeError`] naming the flag that is out of range, or the pair
    /// that is inverted; [`Config::validate`] refuses such a configuration
    /// before this is called.
    pub fn port_range(&self) -> Result<PortRange, PortRangeError> {
        PortRange::new(
            self.port_range.port_range_start,
            self.port_range.port_range_end,
        )
    }
}
