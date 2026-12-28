// SPDX-License-Identifier: AGPL-3.0-only
//! The options of member forwarding, `--member-forwarding`,
//! `--max-forwarded-paths` and `--forwarded-gib-per-day` (ADR 0040 section 3),
//! validated at start-up by [`Config::validate`]. The other limits have no option.

use std::{sync::LazyLock, time::Duration};

use clap::{Arg, ArgGroup, ArgMatches, value_parser};
use pigeon_net::{
    bulk::{BulkLimits, BulkLimitsError},
    forwarding::{ForwardingLimits, ForwardingLimitsError, ForwardingSettings, PathNetwork},
};

use super::{
    Config,
    builder::{ExtractError, option, required},
    id,
};
use crate::forwarding::Forwarding;

/// The defaults of the two numbers, which are those of the public network. The bulk
/// streams of a connection change neither.
static DEFAULTS: LazyLock<ForwardingSettings> =
    LazyLock::new(|| ForwardingSettings::of(PathNetwork::Public, 1));

/// The default of `--max-forwarded-paths`, as `clap` takes it.
static DEFAULT_PATHS_TEXT: LazyLock<String> = LazyLock::new(|| DEFAULTS.max_paths.to_string());

/// The default of `--forwarded-gib-per-day`, as `clap` takes it.
static DEFAULT_GIB_TEXT: LazyLock<String> = LazyLock::new(|| DEFAULTS.gib_per_day.to_string());

/// The raw options; [`Config::member_forwarding`] validates them.
#[derive(Clone, Copy, Debug)]
pub struct MemberForwardingArgs {
    /// Whether this node passes data on for others. Off unless set.
    pub member_forwarding: bool,
    /// Paths at once on the public network. 1 to 128. A private network has 4, or this
    /// number when it is lower.
    pub max_forwarded_paths: u32,
    /// GiB in 24 hours, for each network. 1 to 1024.
    pub forwarded_gib_per_day: u32,
}

impl MemberForwardingArgs {
    /// The group of these options in the definition of the program.
    pub(super) fn group() -> ArgGroup {
        ArgGroup::new("MemberForwardingArgs").multiple(true).args([
            id::MEMBER_FORWARDING,
            id::MAX_FORWARDED_PATHS,
            id::FORWARDED_GIB_PER_DAY,
        ])
    }

    /// The arguments of these options, in the order of the help.
    pub(super) fn arguments() -> [Arg; 3] {
        [
            option(
                id::MEMBER_FORWARDING,
                "member-forwarding",
                "BOOL",
                "PIGEON_MEMBER_FORWARDING",
                "Pass encrypted data on between two nodes of one network that cannot reach each \
                 other. Off by default. On the public network it also needs `--relay-server true`",
            )
            .value_parser(value_parser!(bool))
            .default_value("false"),
            option(
                id::MAX_FORWARDED_PATHS,
                "max-forwarded-paths",
                "MAX_FORWARDED_PATHS",
                "PIGEON_MAX_FORWARDED_PATHS",
                "Paths that this node carries at once on the public network, over all sources. A \
                 private network has 4 of its own, or this number when it is lower. 1 to 128",
            )
            .value_parser(value_parser!(u32))
            .default_value(DEFAULT_PATHS_TEXT.as_str()),
            option(
                id::FORWARDED_GIB_PER_DAY,
                "forwarded-gib-per-day",
                "FORWARDED_GIB_PER_DAY",
                "PIGEON_FORWARDED_GIB_PER_DAY",
                "GiB that this node passes on in 24 hours, for each of its networks; one source \
                 has at most an eighth of them. 1 to 1024",
            )
            .value_parser(value_parser!(u32))
            .default_value(DEFAULT_GIB_TEXT.as_str()),
        ]
    }

    /// Reads the options out of the matches of [`Self::arguments`].
    pub(super) fn from_matches(matches: &mut ArgMatches) -> Result<Self, ExtractError> {
        Ok(Self {
            member_forwarding: required::<bool>(matches, id::MEMBER_FORWARDING)?,
            max_forwarded_paths: required::<u32>(matches, id::MAX_FORWARDED_PATHS)?,
            forwarded_gib_per_day: required::<u32>(matches, id::FORWARDED_GIB_PER_DAY)?,
        })
    }
}

impl Config {
    /// What this node does with paths in an instance of `network`. On the public
    /// network it forwards only when it is a relay too, because a target is linked
    /// to it by a reservation.
    ///
    /// # Errors
    /// [`ForwardingLimitsError`] naming the option outside its range, also with
    /// forwarding off.
    pub fn member_forwarding(
        &self,
        network: PathNetwork,
    ) -> Result<Forwarding, ForwardingLimitsError> {
        let options = &self.forwarding;
        // The count of connections changes nothing in the share of one of them.
        let streams = self
            .bulk_limits(0)
            .ok()
            .and_then(|limits| u32::try_from(limits.per_connection()).ok())
            .unwrap_or(0);
        let mut settings = ForwardingSettings::of(network, streams);
        settings.gib_per_day = options.forwarded_gib_per_day;
        let has_links = match network {
            PathNetwork::Public => {
                settings.max_paths = options.max_forwarded_paths;
                self.relay.relay_server
            }
            PathNetwork::Private => {
                settings.max_paths = settings.max_paths.min(options.max_forwarded_paths);
                true
            }
        };
        let handshake = Duration::from_secs(self.handshake_timeout_secs.into());
        Ok(Forwarding {
            is_on: options.member_forwarding && has_links,
            limits: ForwardingLimits::new(settings, handshake, streams)?,
        })
    }

    /// Refuses the options that [`Self::member_forwarding`] or [`Self::bulk_limits`] of the
    /// whole node refuses.
    pub(super) fn check_member_forwarding(&self) -> Result<(), String> {
        self.member_forwarding(PathNetwork::Public)
            .map_err(|error| error.to_string())?;
        self.bulk_limits(self.max_incoming_connections)
            .map_err(|error| format!("--max-incoming-connections is too high: {error}"))?;
        Ok(())
    }

    /// The bulk streams of an instance that takes `incoming` connections.
    ///
    /// # Errors
    /// [`BulkLimitsError`] when so many connections need more bulk streams than a node
    /// holds.
    pub(crate) fn bulk_limits(&self, incoming: u32) -> Result<BulkLimits, BulkLimitsError> {
        let incoming = usize::try_from(incoming).unwrap_or(usize::MAX);
        BulkLimits::for_node(incoming, self.streams_per_connection_cap())
    }
}

#[cfg(test)]
mod tests {
    use clap::Parser as _;

    use super::*;

    /// 4 bulk streams for each connection, and 10 connections that the node dials.
    #[test]
    fn a_node_with_more_connections_than_its_bulk_streams_allow_does_not_start() {
        let refusal = |connections: &str, streams: &str| {
            let options = [
                "pigeon-node",
                "--max-incoming-connections",
                connections,
                "--max-streams-per-connection",
                streams,
            ];
            let config = Config::try_parse_from(options).unwrap();
            config.check_member_forwarding().err()
        };
        assert_eq!(refusal("16374", "4"), None);
        assert_eq!(refusal("32758", "2"), None);
        let refused = refusal("16375", "4").unwrap();
        assert!(refused.contains("--max-incoming-connections"), "{refused}");
    }

    #[test]
    fn a_connection_carries_as_many_bulk_streams_as_request_streams_and_at_most_four() {
        for (streams, bulk) in [("1", 1), ("3", 3), ("4", 4), ("9", 4)] {
            let options = ["pigeon-node", "--max-streams-per-connection", streams];
            let config = Config::try_parse_from(options).unwrap();
            let limits = config.bulk_limits(16).unwrap();
            assert_eq!(limits.per_connection(), bulk, "{streams} request streams");
            let forwarding = config.member_forwarding(PathNetwork::Private).unwrap();
            let paths = forwarding.limits.settings().paths_per_target;
            assert_eq!(usize::try_from(paths).unwrap(), bulk);
        }
    }
}
