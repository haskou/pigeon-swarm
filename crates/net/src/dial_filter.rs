// SPDX-License-Identifier: AGPL-3.0-only
//! The one dial filter of the public network (docs/adr/0015-call-signal-path.md
//! "What the gateway dials"; networks design section 4.3.1): an
//! address learned from the network is dialled, or cached, only when
//! [`check_dial`] admits it.
//!
//! It refuses the address class of `pigeon_proto::address_class` (never a
//! second copy of that list), the private ranges, the documentation, 6to4 and
//! Teredo ranges, the deprecated `::/96`, and every other range the IANA
//! special-purpose registries do not mark globally reachable (the table in `ranges`). A
//! name is refused too: it resolves after the filter and could point anywhere.
//! [`DialPolicy::PublicPlusInternal`] admits RFC 1918, ULA and CGNAT as well,
//! for a network that is private by construction, and nothing else.
//!
//! An address in the NAT64 prefix `64:ff9b::/96` is judged by the IPv4 address
//! it carries, under the default policy: RFC 6052 section 3.1 forbids the
//! prefix to stand for a non-global IPv4 address, so the override never admits
//! one behind it.

mod ranges;

use std::{
    error::Error,
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

use libp2p::{Multiaddr, multiaddr::Protocol};
use pigeon_proto::address_class::{ClassRefusal, refused_class};

use ranges::{IPV4, IPV6, Kind, Range};

/// Which addresses the node dials.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DialPolicy {
    /// Only addresses another machine on the public network can reach.
    #[default]
    Public,
    /// The public addresses and the private ranges of RFC 1918, ULA and CGNAT.
    /// The address class stays refused.
    PublicPlusInternal,
}

/// Why an address is not dialled.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DialRefused {
    /// The address does not start with an IP address and a TCP or UDP port.
    NoHostAndPort,
    /// Another host or port stands behind the first ones.
    SecondHostOrPort,
    /// The address is in the class no other machine can reach.
    Class(ClassRefusal),
    /// The address is in a range the policy does not admit.
    Range(&'static str),
}

impl fmt::Display for DialRefused {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoHostAndPort => formatter.write_str("not an IP address with a port"),
            Self::SecondHostOrPort => formatter.write_str("a second host or port behind the first"),
            Self::Class(_) => formatter.write_str("an address that no other machine can reach"),
            Self::Range(name) => write!(formatter, "address in {name}"),
        }
    }
}

impl Error for DialRefused {}

/// Whether `address` may be dialled under `policy`: its host is an IP address
/// outside every refused range, and its port is not 0. No other host or port may
/// follow, because a transport dials the last ones of an address. What else follows
/// (`/quic-v1`, `/p2p/<id>`) is the caller's.
///
/// # Errors
/// [`DialRefused`] naming the shape, the class or the range.
pub fn check_dial(address: &Multiaddr, policy: DialPolicy) -> Result<(), DialRefused> {
    let mut parts = address.iter();
    let ip = match parts.next() {
        Some(Protocol::Ip4(ip)) => IpAddr::V4(ip),
        Some(Protocol::Ip6(ip)) => IpAddr::V6(ip),
        _ => return Err(DialRefused::NoHostAndPort),
    };
    let Some(Protocol::Tcp(port) | Protocol::Udp(port)) = parts.next() else {
        return Err(DialRefused::NoHostAndPort);
    };
    if parts.any(|part| is_host_or_port(&part)) {
        return Err(DialRefused::SecondHostOrPort);
    }
    judge(ip, port, policy)
}

/// Whether `part` says where a transport connects to.
const fn is_host_or_port(part: &Protocol<'_>) -> bool {
    matches!(
        part,
        Protocol::Ip4(_)
            | Protocol::Ip6(_)
            | Protocol::Ip6zone(_)
            | Protocol::Dns(_)
            | Protocol::Dns4(_)
            | Protocol::Dns6(_)
            | Protocol::Dnsaddr(_)
            | Protocol::Tcp(_)
            | Protocol::Udp(_)
            | Protocol::Sctp(_)
            | Protocol::Dccp(_)
    )
}

fn judge(ip: IpAddr, port: u16, policy: DialPolicy) -> Result<(), DialRefused> {
    if let Some(class) = refused_class(ip, port) {
        return Err(DialRefused::Class(class));
    }
    match ip {
        IpAddr::V4(ip) => refuse_in(&IPV4, ip.to_bits().into(), policy),
        IpAddr::V6(ip) => match nat64_embedded(ip) {
            Some(embedded) => judge(IpAddr::V4(embedded), port, DialPolicy::Public),
            None => refuse_in(&IPV6, ip.to_bits(), policy),
        },
    }
}

/// The first range of `ranges` that holds `address` and that `policy` does not
/// admit.
fn refuse_in(ranges: &[Range], address: u128, policy: DialPolicy) -> Result<(), DialRefused> {
    let admitted =
        |range: &Range| range.kind == Kind::Internal && policy == DialPolicy::PublicPlusInternal;
    match ranges
        .iter()
        .find(|range| range.contains(address) && !admitted(range))
    {
        Some(range) => Err(DialRefused::Range(range.name)),
        None => Ok(()),
    }
}

/// The IPv4 address in the last 32 bits of `address` when it is in the NAT64
/// well-known prefix `64:ff9b::/96`.
pub(crate) fn nat64_embedded(address: Ipv6Addr) -> Option<Ipv4Addr> {
    match address.octets() {
        [0, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0, a, b, c, d] => {
            Some(Ipv4Addr::new(a, b, c, d))
        }
        _ => None,
    }
}

#[cfg(test)]
mod refusal_tests;
#[cfg(test)]
mod tests;
