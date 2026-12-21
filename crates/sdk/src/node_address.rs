// SPDX-License-Identifier: AGPL-3.0-only
//! A node typed as a name and a port (networks design, "Node address and authentication"): the
//! grammar of what a person may type, the refusal of meaningless destinations, the stored form
//! that always keeps the node id, and the first-use rule that learns the id once and refuses a
//! different one afterwards.
//!
//! [`NodeEndpoint`] is the typed `name:port`. [`check_destination`] is the one rule on the
//! addresses a name resolved to. [`KnownNode`] is an endpoint with the id that its first
//! authenticated handshake showed, and its text is the stored address. [`reach_node`] joins them:
//! it asks a [`NodeProbe`](crate::port::NodeProbe) for the id that the handshake proves and never
//! takes an id from any other source. [`TypedNodes`] and [`ThirdPartyAddresses`] say which dials
//! the person typed and the setting for every other address.

mod destination;
mod known;
mod reach;
#[cfg(test)]
mod tests;
mod typed_nodes;

use std::{fmt, net::Ipv4Addr, num::NonZeroU16};

use multiaddr::{Multiaddr, Protocol};

pub use destination::{DestinationRefused, check_destination};
pub use known::{KnownNode, SHORT_ID_CHARACTERS};
pub use reach::{DifferentNode, ReachError, ReachedNode, reach_node};
pub use typed_nodes::{ThirdPartyAddresses, TypedNodes};

/// The longest name a node can be typed with, in characters (the limit of a DNS name).
pub const MAX_HOST_CHARACTERS: usize = 253;

/// The most digits of a port, `65535`.
const MAX_PORT_DIGITS: usize = 5;

/// Why a typed `name:port` is not a node address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum NodeAddressError {
    /// There is no `:port` after the name.
    #[error("the node address has no port")]
    MissingPort,
    /// The port is not a number made of digits only.
    #[error("the port is not a number")]
    PortNotANumber,
    /// The port is 0 or above 65535.
    #[error("the port is not between 1 and 65535")]
    PortOutOfRange,
    /// The name is empty.
    #[error("the node name is empty")]
    EmptyHost,
    /// The name is longer than 253 characters.
    #[error("the node name is longer than 253 characters")]
    HostTooLong,
    /// The name holds a character other than an ASCII letter, a digit, a hyphen or a dot.
    #[error("the node name holds a character other than letters, digits, hyphens and dots")]
    HostCharacter,
    /// The name has an empty part between two dots, or starts or ends with a dot.
    #[error("the node name has an empty part")]
    EmptyLabel,
    /// The stored text is not an address that [`KnownNode::address`] writes.
    #[error("the stored node address is not a name and port with a node id")]
    NotAStoredAddress,
}

/// How the host of an endpoint is written: a DNS name, or an IPv4 literal.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Host {
    Name(String),
    Ipv4(Ipv4Addr),
}

/// A node typed as a name and a port: ASCII letters, digits, hyphens and dots, at most 253
/// characters, then `:` and a port from 1 to 65535, and nothing else. A name of four numbers
/// separated by dots that is an IPv4 address is kept as that address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeEndpoint {
    host: Host,
    port: NonZeroU16,
}

impl NodeEndpoint {
    /// The endpoint of `text`, written `name:port`.
    ///
    /// # Errors
    /// [`NodeAddressError`] naming the first rule that `text` breaks: the port is split off
    /// first, then the name is checked, then the port.
    pub fn parse(text: &str) -> Result<Self, NodeAddressError> {
        let (host, port) = text.rsplit_once(':').ok_or(NodeAddressError::MissingPort)?;
        Ok(Self {
            host: parse_host(host)?,
            port: parse_port(port)?,
        })
    }

    /// The name or the IPv4 address as typed, without the port.
    #[must_use]
    pub fn host(&self) -> String {
        match &self.host {
            Host::Name(name) => name.clone(),
            Host::Ipv4(address) => address.to_string(),
        }
    }

    /// The port, 1 to 65535.
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port.get()
    }

    /// The address of this endpoint as a multiaddr without the node id: `/dns/<name>/tcp/<port>`,
    /// or `/ip4/<address>/tcp/<port>` for an IPv4 literal.
    #[must_use]
    pub fn multiaddr(&self) -> Multiaddr {
        let host = match &self.host {
            Host::Name(name) => Protocol::Dns(name.as_str().into()),
            Host::Ipv4(address) => Protocol::Ip4(*address),
        };
        Multiaddr::empty()
            .with(host)
            .with(Protocol::Tcp(self.port()))
    }
}

/// The host of `text`: the rules on the name, in the order of [`NodeAddressError`].
fn parse_host(text: &str) -> Result<Host, NodeAddressError> {
    if text.is_empty() {
        return Err(NodeAddressError::EmptyHost);
    }
    if text.len() > MAX_HOST_CHARACTERS {
        return Err(NodeAddressError::HostTooLong);
    }
    if !text
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'.')
    {
        return Err(NodeAddressError::HostCharacter);
    }
    if text.split('.').any(str::is_empty) {
        return Err(NodeAddressError::EmptyLabel);
    }
    Ok(text
        .parse::<Ipv4Addr>()
        .map_or_else(|_| Host::Name(text.to_owned()), Host::Ipv4))
}

/// The port of `text`: digits only, from 1 to 65535.
fn parse_port(text: &str) -> Result<NonZeroU16, NodeAddressError> {
    if text.is_empty() {
        return Err(NodeAddressError::MissingPort);
    }
    if !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(NodeAddressError::PortNotANumber);
    }
    if text.len() > MAX_PORT_DIGITS {
        return Err(NodeAddressError::PortOutOfRange);
    }
    text.parse::<NonZeroU16>()
        .map_err(|_| NodeAddressError::PortOutOfRange)
}

impl fmt::Display for NodeEndpoint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}:{}", self.host(), self.port())
    }
}
