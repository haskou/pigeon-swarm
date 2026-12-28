// SPDX-License-Identifier: AGPL-3.0-only
//! The options of the circuit relay (networks design section 4.3.5), validated at start-up
//! by [`Config::validate`]: `--relay-server`, `--max-relay-reservations` and
//! `--max-relay-circuits` of a node that is one, `--public-address` and `--relays` of a node
//! that may need one. The other numbers of the relay have no option.

use std::sync::LazyLock;

use clap::{Arg, ArgAction, ArgGroup, ArgMatches, value_parser};
use libp2p::{Multiaddr, multiaddr::Protocol};
use pigeon_net::dial_filter::check_dial;

use super::{
    Config,
    builder::{ExtractError, option, repeated, required},
    id,
};
use crate::relay::limits::{RelayLimits, RelayLimitsError, RelaySettings};

/// The most addresses that `--public-address` names.
const MAX_PUBLIC_ADDRESSES: usize = 8;

/// The most relays that a node asks.
const MAX_RELAYS: usize = 8;

/// The default of `--max-relay-reservations`, as `clap` takes it.
static DEFAULT_RESERVATIONS_TEXT: LazyLock<String> =
    LazyLock::new(|| RelaySettings::default().max_reservations.to_string());

/// The default of `--max-relay-circuits`, as `clap` takes it.
static DEFAULT_CIRCUITS_TEXT: LazyLock<String> =
    LazyLock::new(|| RelaySettings::default().max_circuits.to_string());

/// The raw options; [`Config::relay_limits`] validates them.
#[derive(Clone, Debug)]
pub struct RelayArgs {
    /// Whether this node is a relay for others. Off unless set.
    pub relay_server: bool,
    /// Guests at once. 1 to 64, and at most half of the incoming connections of the
    /// public network when the relay is on.
    pub max_relay_reservations: u32,
    /// Circuits at once. 1 to 64.
    pub max_relay_circuits: u32,
    /// The addresses at which others reach this node, as its operator knows them. At most 8.
    pub public_addresses: Vec<Multiaddr>,
    /// Relays to ask when others cannot reach this node. 0 to 8.
    pub relays: u32,
}

/// What a node does when others may not reach it, validated.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayClient {
    /// The addresses at which others reach this node.
    pub public_addresses: Vec<Multiaddr>,
    /// Relays to ask when others cannot reach this node.
    pub relays: usize,
}

/// Why the options of a node that may need a relay are refused. Each text names the option.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RelayClientError {
    /// `--public-address` was given more than 8 times.
    #[error("--public-address takes at most 8 addresses")]
    TooManyAddresses,
    /// The address is not a public TCP or QUIC address of one IP, or names more than that.
    #[error(
        "--public-address {0} must be a public address like /ip4/<ip>/tcp/<port> or \
         /ip4/<ip>/udp/<port>/quic-v1, with nothing behind it"
    )]
    Address(Multiaddr),
    /// `--relays` is above 8.
    #[error("--relays must be 0 to 8")]
    Relays,
}

/// Whether `address` is TCP or QUIC at one IP address, with nothing behind it.
fn is_transport_of_one_ip(address: &Multiaddr) -> bool {
    matches!(
        address.iter().collect::<Vec<_>>().as_slice(),
        [Protocol::Ip4(_) | Protocol::Ip6(_), Protocol::Tcp(_)]
            | [
                Protocol::Ip4(_) | Protocol::Ip6(_),
                Protocol::Udp(_),
                Protocol::QuicV1
            ]
    )
}

impl RelayArgs {
    /// The group of these options in the definition of the program.
    pub(super) fn group() -> ArgGroup {
        ArgGroup::new("RelayArgs").multiple(true).args([
            id::RELAY_SERVER,
            id::MAX_RELAY_RESERVATIONS,
            id::MAX_RELAY_CIRCUITS,
            id::PUBLIC_ADDRESSES,
            id::RELAYS,
        ])
    }

    /// The arguments of these options, in the order of the help.
    pub(super) fn arguments() -> [Arg; 5] {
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
            option(
                id::PUBLIC_ADDRESSES,
                "public-address",
                "ADDRESS",
                "PIGEON_PUBLIC_ADDRESS",
                "An address at which others reach this node, for example the outer address of a \
                 router that forwards a port to it (repeatable, or comma-separated). Up to 8. A \
                 node with one asks no relay",
            )
            .action(ArgAction::Append)
            .value_delimiter(',')
            .value_parser(value_parser!(Multiaddr)),
            option(
                id::RELAYS,
                "relays",
                "RELAYS",
                "PIGEON_RELAYS",
                "Relays to ask for a place when others cannot reach this node, among the nodes \
                 that it dialed. 0 to 8, 0 asks none",
            )
            .value_parser(value_parser!(u32))
            .default_value("3"),
        ]
    }

    /// Reads the options out of the matches of [`Self::arguments`].
    pub(super) fn from_matches(matches: &mut ArgMatches) -> Result<Self, ExtractError> {
        Ok(Self {
            relay_server: required::<bool>(matches, id::RELAY_SERVER)?,
            max_relay_reservations: required::<u32>(matches, id::MAX_RELAY_RESERVATIONS)?,
            max_relay_circuits: required::<u32>(matches, id::MAX_RELAY_CIRCUITS)?,
            public_addresses: repeated::<Multiaddr>(matches, id::PUBLIC_ADDRESSES)?,
            relays: required::<u32>(matches, id::RELAYS)?,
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

    /// What this node does when others may not reach it, validated.
    ///
    /// # Errors
    /// [`RelayClientError`] naming the option; [`Config::validate`] refuses such a
    /// configuration before this is called.
    pub fn relay_client(&self) -> Result<RelayClient, RelayClientError> {
        let public_addresses = self.relay.public_addresses.clone();
        if public_addresses.len() > MAX_PUBLIC_ADDRESSES {
            return Err(RelayClientError::TooManyAddresses);
        }
        let policy = self.dial_policy();
        if let Some(refused) = public_addresses.iter().find(|address| {
            !is_transport_of_one_ip(address) || check_dial(address, policy).is_err()
        }) {
            return Err(RelayClientError::Address(refused.clone()));
        }
        let relays = usize::try_from(self.relay.relays)
            .ok()
            .filter(|relays| *relays <= MAX_RELAYS)
            .ok_or(RelayClientError::Relays)?;
        Ok(RelayClient {
            public_addresses,
            relays,
        })
    }
}
