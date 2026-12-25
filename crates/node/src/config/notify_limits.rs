// SPDX-License-Identifier: AGPL-3.0-only
//! The notify stream caps of [`Config`] (ADR 0036 rule 5): the flag
//! `--max-notify-streams`, and the two caps of authenticated streams that the
//! connection limits derive, validated at start-up by [`Config::validate`].
//!
//! The caps per connection and per mailbox are protocol values (one each), not
//! settings. The per-node cap is the flag, and unset it is half the established
//! connections; the per-prefix cap is half the share of a prefix, so a change of
//! `--max-incoming-per-prefix` moves it.

use clap::{Arg, ArgMatches, value_parser};

use crate::connection_gate::LevelCaps;

use super::{
    Config,
    builder::{ExtractError, option, optional},
    id,
};

/// The flag whose range depends on `--max-incoming-connections`.
const FLAG: &str = "--max-notify-streams";

/// Why the notify caps are refused at start-up. The text names the flag, so the
/// node can print it as the reason it does not start.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum NotifyLimitsError {
    /// `--max-notify-streams` is 0 or above `--max-incoming-connections`.
    #[error("{flag} must be {min} to {max} (--max-incoming-connections)")]
    OutOfRange {
        /// The flag that is out of range.
        flag: &'static str,
        /// The least valid value.
        min: u32,
        /// The greatest valid value.
        max: u32,
    },
}

/// The validated caps of authenticated notify streams (ADR 0036 rule 5): the
/// per-node cap and the per-prefix cap. Both are at least 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NotifyLimits {
    per_node: usize,
    per_prefix: usize,
}

/// Half of `count`, and never less than one: a node or prefix that admits a
/// connection admits one notify stream.
const fn half(count: u32) -> u32 {
    let half = count / 2;
    if half == 0 { 1 } else { half }
}

impl NotifyLimits {
    /// The caps for `max_notify_streams` (unset: half of
    /// `max_incoming_connections`) under the connection limits.
    ///
    /// # Errors
    /// [`NotifyLimitsError`] when `max_notify_streams` is 0 or above
    /// `max_incoming_connections`.
    pub fn new(
        max_notify_streams: Option<u32>,
        max_incoming_connections: u32,
        max_incoming_per_prefix: u32,
    ) -> Result<Self, NotifyLimitsError> {
        let per_node = match max_notify_streams {
            None => half(max_incoming_connections),
            Some(cap) if (1..=max_incoming_connections).contains(&cap) => cap,
            Some(_) => {
                return Err(NotifyLimitsError::OutOfRange {
                    flag: FLAG,
                    min: 1,
                    max: max_incoming_connections,
                });
            }
        };
        Ok(Self {
            per_node: usize::try_from(per_node).unwrap_or(usize::MAX),
            per_prefix: usize::try_from(half(max_incoming_per_prefix)).unwrap_or(usize::MAX),
        })
    }

    /// Accepted notify streams the node holds at most.
    #[must_use]
    pub const fn per_node(&self) -> usize {
        self.per_node
    }

    /// Accepted notify streams one source prefix holds at most.
    #[must_use]
    pub const fn per_prefix(&self) -> usize {
        self.per_prefix
    }

    /// What one source holds at most at its base prefix, its `/48` and its `/32`, derived from
    /// the per-prefix cap under the per-node cap (ADR 0036 rule 5).
    pub(crate) fn level_caps(&self) -> LevelCaps {
        let count = |streams: usize| u64::try_from(streams).unwrap_or(u64::MAX);
        LevelCaps::from_share(count(self.per_prefix), Some(count(self.per_node)))
    }
}

/// The raw flag; [`Config::notify_limits`] validates it.
#[derive(Clone, Debug)]
pub struct NotifyArgs {
    /// Most accepted notify streams the node holds over all connections (ADR
    /// 0036 rule 5). 1 to the connections of the public instance; unset, half of
    /// them.
    pub max_notify_streams: Option<u32>,
}

impl NotifyArgs {
    /// The arguments of this flag, in the order of the help.
    pub(super) fn arguments() -> [Arg; 1] {
        [option(
            id::MAX_NOTIFY_STREAMS,
            "max-notify-streams",
            "MAX_NOTIFY_STREAMS",
            "PIGEON_MAX_NOTIFY_STREAMS",
            "Most accepted new-message notice streams the node holds over all connections (ADR \
             0036 rule 5). 1 to `--max-incoming-connections` less the share of the private \
             networks; unset, half of it (59 at the default). A client refused with no capacity \
             polls as before",
        )
        .value_parser(value_parser!(u32))]
    }

    /// Reads the flag out of the matches of [`Self::arguments`].
    pub(super) fn from_matches(matches: &mut ArgMatches) -> Result<Self, ExtractError> {
        Ok(Self {
            max_notify_streams: optional::<u32>(matches, id::MAX_NOTIFY_STREAMS)?,
        })
    }
}

impl Config {
    /// The caps of authenticated notify streams, validated.
    ///
    /// # Errors
    /// [`NotifyLimitsError`] when `--max-notify-streams` is out of range;
    /// [`Config::validate`] refuses such a configuration before this is called.
    pub fn notify_limits(&self) -> Result<NotifyLimits, NotifyLimitsError> {
        NotifyLimits::new(
            self.notify.max_notify_streams,
            self.public_incoming_connections(),
            self.max_incoming_per_prefix,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_caps_at_the_defaults_are_59_per_node_and_8_per_prefix() {
        let limits = NotifyLimits::new(None, 118, 16).unwrap();
        assert_eq!(limits.per_node(), 59);
        assert_eq!(limits.per_prefix(), 8);
    }

    #[test]
    fn an_explicit_cap_replaces_the_half_of_the_connections() {
        assert_eq!(NotifyLimits::new(Some(7), 118, 16).unwrap().per_node(), 7);
    }

    #[test]
    fn the_range_is_one_to_the_incoming_connections_at_both_ends() {
        assert!(NotifyLimits::new(Some(1), 118, 16).is_ok());
        assert!(NotifyLimits::new(Some(118), 118, 16).is_ok());
        for refused in [0, 119] {
            assert_eq!(
                NotifyLimits::new(Some(refused), 118, 16),
                Err(NotifyLimitsError::OutOfRange {
                    flag: "--max-notify-streams",
                    min: 1,
                    max: 118,
                })
            );
        }
    }

    #[test]
    fn a_node_or_prefix_of_one_connection_gets_one_stream() {
        let limits = NotifyLimits::new(None, 1, 1).unwrap();
        assert_eq!((limits.per_node(), limits.per_prefix()), (1, 1));
    }

    #[test]
    fn an_odd_count_rounds_the_half_down() {
        let limits = NotifyLimits::new(None, 119, 17).unwrap();
        assert_eq!((limits.per_node(), limits.per_prefix()), (59, 8));
    }

    #[test]
    fn the_refusal_names_the_flag_and_both_ends() {
        let text = NotifyLimits::new(Some(0), 118, 16).unwrap_err().to_string();
        assert_eq!(
            text,
            "--max-notify-streams must be 1 to 118 (--max-incoming-connections)"
        );
    }
}
