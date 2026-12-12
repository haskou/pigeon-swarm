// SPDX-License-Identifier: AGPL-3.0-only
//! The port of a listen address, through the port registry: a port 0 takes a
//! free port of the configured range, an explicit port is claimed as given
//! (networks design section 4.2.2).

use std::net::IpAddr;

use libp2p::{Multiaddr, multiaddr::Protocol};

use super::NodeError;
use crate::{
    config::PortRange,
    port_registry::{PortLease, PortProtocol, PortRegistry},
};

/// The IP address, protocol and port of an address of the shapes
/// `/ip4|ip6/<address>/tcp/<port>` and `/ip4|ip6/<address>/udp/<port>[/...]`.
struct Endpoint {
    ip: IpAddr,
    protocol: PortProtocol,
    port: u16,
}

impl Endpoint {
    /// `None` for an address that is not a TCP or UDP endpoint: nothing to claim.
    fn of(address: &Multiaddr) -> Option<Self> {
        let mut parts = address.iter();
        let ip = match parts.next()? {
            Protocol::Ip4(ip) => IpAddr::V4(ip),
            Protocol::Ip6(ip) => IpAddr::V6(ip),
            _ => return None,
        };
        let (protocol, port) = match parts.next()? {
            Protocol::Tcp(port) => (PortProtocol::Tcp, port),
            Protocol::Udp(port) => (PortProtocol::Udp, port),
            _ => return None,
        };
        Some(Self { ip, protocol, port })
    }
}

/// `address` with its TCP or UDP port replaced by `port`.
fn with_port(address: &Multiaddr, port: u16) -> Multiaddr {
    address
        .iter()
        .map(|part| match part {
            Protocol::Tcp(_) => Protocol::Tcp(port),
            Protocol::Udp(_) => Protocol::Udp(port),
            other => other,
        })
        .collect()
}

/// The address to listen on and the lease that holds its pair. Port 0 becomes a
/// port of `range`; any other port is claimed as given. An address that is not
/// a TCP or UDP endpoint comes back as it is, with no lease.
///
/// # Errors
/// [`NodeError::Port`] naming `address`, with the refusal of the registry as its
/// source.
pub(super) fn reserve(
    registry: &PortRegistry,
    range: PortRange,
    address: &Multiaddr,
) -> Result<(Multiaddr, Option<PortLease>), NodeError> {
    let Some(endpoint) = Endpoint::of(address) else {
        return Ok((address.clone(), None));
    };
    let lease = if endpoint.port == 0 {
        registry.allocate(endpoint.ip, range, endpoint.protocol)
    } else {
        registry.claim(endpoint.ip, endpoint.protocol, endpoint.port)
    }
    .map_err(|reason| NodeError::Port {
        addr: address.clone(),
        reason,
    })?;
    Ok((with_port(address, lease.port()), Some(lease)))
}

#[cfg(test)]
mod tests;
