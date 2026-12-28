// SPDX-License-Identifier: AGPL-3.0-only
//! The options of the circuit relay, `--relay-server`, `--max-relay-reservations` and
//! `--max-relay-circuits` (networks design section 4.3.5), validated at start-up by
//! [`Config::validate`]. The other numbers of the relay have no option.

use std::sync::LazyLock;

use clap::{Arg, ArgGroup, ArgMatches, value_parser};

use super::{
    Config,
    builder::{ExtractError, option, required},
    id,
};
use crate::relay::limits::{RelayLimits, RelayLimitsError, RelaySettings};

/// The default of `--max-relay-reservations`, as `clap` takes it.
static DEFAULT_RESERVATIONS_TEXT: LazyLock<String> =
    LazyLock::new(|| RelaySettings::default().max_reservations.to_string());

/// The default of `--max-relay-circuits`, as `clap` takes it.
static DEFAULT_CIRCUITS_TEXT: LazyLock<String> =
    LazyLock::new(|| RelaySettings::default().max_circuits.to_string());

/// The raw options; [`Config::relay_limits`] validates them.
#[derive(Clone, Copy, Debug)]
pub struct RelayArgs {
    /// Whether this node is a relay for others. Off unless set.
    pub relay_server: bool,
    /// Guests at once. 1 to 64, and at most half of the incoming connections of the
    /// public network when the relay is on.
    pub max_relay_reservations: u32,
    /// Circuits at once. 1 to 64.
    pub max_relay_circuits: u32,
}

impl RelayArgs {
    /// The group of these options in the definition of the program.
    pub(super) fn group() -> ArgGroup {
        ArgGroup::new("RelayArgs").multiple(true).args([
            id::RELAY_SERVER,
            id::MAX_RELAY_RESERVATIONS,
            id::MAX_RELAY_CIRCUITS,
        ])
    }

    /// The arguments of these options, in the order of the help.
    pub(super) fn arguments() -> [Arg; 3] {
        [
            option(
                id::RELAY_SERVER,
                "relay-server",
                "BOOL",
                "PIGEON_RELAY_SERVER",
                "Be a circuit relay of the public network: keep places for nodes that nobody can \
                 reach, and pass signalling to them. Off by default. It needs an address that \
                 others can reach and `--max-streams-per-connection` of 3 or more",
            )
            .value_parser(value_parser!(bool))
            .default_value("false"),
            option(
                id::MAX_RELAY_RESERVATIONS,
                "max-relay-reservations",
                "MAX_RELAY_RESERVATIONS",
                "PIGEON_MAX_RELAY_RESERVATIONS",
                "Nodes that hold a place at this relay at once, over all sources. Each one holds \
                 one incoming connection for as long as it stays. 1 to 64, and at most half of \
                 the incoming connections of the public network",
            )
            .value_parser(value_parser!(u32))
            .default_value(DEFAULT_RESERVATIONS_TEXT.as_str()),
            option(
                id::MAX_RELAY_CIRCUITS,
                "max-relay-circuits",
                "MAX_RELAY_CIRCUITS",
                "PIGEON_MAX_RELAY_CIRCUITS",
                "Circuits that this relay carries at once, over all sources. A circuit ends \
                 after 30 seconds or 64 KiB. 1 to 64",
            )
            .value_parser(value_parser!(u32))
            .default_value(DEFAULT_CIRCUITS_TEXT.as_str()),
        ]
    }

    /// Reads the options out of the matches of [`Self::arguments`].
    pub(super) fn from_matches(matches: &mut ArgMatches) -> Result<Self, ExtractError> {
        Ok(Self {
            relay_server: required::<bool>(matches, id::RELAY_SERVER)?,
            max_relay_reservations: required::<u32>(matches, id::MAX_RELAY_RESERVATIONS)?,
            max_relay_circuits: required::<u32>(matches, id::MAX_RELAY_CIRCUITS)?,
        })
    }
}

impl Config {
    /// The limits of the relay, validated; `None` when this node is no relay. A number
    /// outside its range is refused with the relay off as well.
    ///
    /// # Errors
    /// [`RelayLimitsError`] naming the option; [`Config::validate`] refuses such a
    /// configuration before this is called.
    pub fn relay_limits(&self) -> Result<Option<RelayLimits>, RelayLimitsError> {
        let limits = RelayLimits::new(RelaySettings {
            max_reservations: self.relay.max_relay_reservations,
            max_circuits: self.relay.max_relay_circuits,
            ..RelaySettings::default()
        })?;
        if !self.relay.relay_server {
            return Ok(None);
        }
        limits
            .on_a_node(
                self.public_incoming_connections(),
                self.max_streams_per_connection,
            )
            .map(Some)
    }
}
