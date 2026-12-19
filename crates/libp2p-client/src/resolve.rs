// SPDX-License-Identifier: AGPL-3.0-only
//! The addresses a dial goes to: a node name is looked up at every connection, and every address
//! it resolved to, or that was written as an IP address, is checked by
//! [`pigeon_sdk::node_address::check_destination`] before anything is dialled. The lookup runs
//! on the blocking pool of the runtime, so it never stalls a task, and its caller bounds it with
//! the connection time limit.

use std::{
    io,
    net::{IpAddr, ToSocketAddrs as _},
};

use libp2p::{Multiaddr, multiaddr::Protocol};
use pigeon_sdk::{error::TransportError, node_address::check_destination};

/// The addresses a name resolved to, or why it gave none.
type Lookup = io::Result<Vec<IpAddr>>;

/// The addresses to dial for `address`, which has no `/p2p` suffix: for a name at its head, one
/// address for each IP address the name resolves to (`/dns4` and `/dns6` keep their own family);
/// for an IP address at its head, that address; each followed by the rest of `address`. An
/// address that starts with neither is returned as it is, for the transport to refuse.
///
/// # Errors
/// [`TransportError::Connect`] with the cause of a failed lookup, of a lookup with no usable
/// address, or of a [`pigeon_sdk::node_address::DestinationRefused`] when any address is not a
/// place a node can be.
pub(crate) async fn destinations(address: &Multiaddr) -> Result<Vec<Multiaddr>, TransportError> {
    let lookup = match address.iter().next() {
        Some(Protocol::Dns(name) | Protocol::Dns4(name) | Protocol::Dns6(name)) => {
            Some(look_up(name.into_owned()).await)
        }
        _ => None,
    };
    rewritten(address, lookup)
}

/// The blocking lookup of `name` on the pool of the runtime. The port of the socket address is
/// not used: only the IP addresses are kept.
async fn look_up(name: String) -> Lookup {
    tokio::task::spawn_blocking(move || {
        (name.as_str(), 0)
            .to_socket_addrs()
            .map(|found| found.map(|socket| socket.ip()).collect())
    })
    .await
    .map_err(io::Error::other)?
}

/// The pure half of [`destinations`]: `lookup` is the answer for the name at the head of
/// `address`, `None` when the head is no name.
fn rewritten(
    address: &Multiaddr,
    lookup: Option<Lookup>,
) -> Result<Vec<Multiaddr>, TransportError> {
    let mut parts = address.iter();
    let found: Vec<IpAddr> = match (parts.next(), lookup) {
        (Some(Protocol::Dns(_)), Some(lookup)) => lookup.map_err(TransportError::connect)?,
        (Some(Protocol::Dns4(_)), Some(lookup)) => lookup
            .map_err(TransportError::connect)?
            .into_iter()
            .filter(IpAddr::is_ipv4)
            .collect(),
        (Some(Protocol::Dns6(_)), Some(lookup)) => lookup
            .map_err(TransportError::connect)?
            .into_iter()
            .filter(IpAddr::is_ipv6)
            .collect(),
        (Some(Protocol::Ip4(ip)), _) => vec![IpAddr::V4(ip)],
        (Some(Protocol::Ip6(ip)), _) => vec![IpAddr::V6(ip)],
        _ => return Ok(vec![address.clone()]),
    };
    if found.is_empty() {
        return Err(TransportError::connect(io::Error::from(
            io::ErrorKind::NotFound,
        )));
    }
    let rest: Vec<Protocol<'_>> = parts.collect();
    found
        .into_iter()
        .map(|ip| {
            check_destination(ip).map_err(TransportError::connect)?;
            let head = match ip {
                IpAddr::V4(ip) => Protocol::Ip4(ip),
                IpAddr::V6(ip) => Protocol::Ip6(ip),
            };
            Ok(std::iter::once(head).chain(rest.iter().cloned()).collect())
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::error::Error as _;

    use pigeon_sdk::node_address::DestinationRefused;

    use super::*;

    fn address(text: &str) -> Multiaddr {
        text.parse().unwrap()
    }

    fn found(texts: &[&str]) -> Vec<IpAddr> {
        texts.iter().map(|text| text.parse().unwrap()).collect()
    }

    fn texts(addresses: &[Multiaddr]) -> Vec<String> {
        addresses.iter().map(ToString::to_string).collect()
    }

    #[test]
    fn a_name_is_replaced_by_each_address_it_resolved_to() {
        let dialled = rewritten(
            &address("/dns/node.example/tcp/2049"),
            Some(Ok(found(&["192.0.2.7", "2001:db8::7"]))),
        )
        .unwrap();
        assert_eq!(
            texts(&dialled),
            ["/ip4/192.0.2.7/tcp/2049", "/ip6/2001:db8::7/tcp/2049"]
        );
    }

    #[test]
    fn dns4_keeps_only_ipv4_addresses_and_dns6_only_ipv6_addresses() {
        let both = ["192.0.2.7", "2001:db8::7"];
        assert_eq!(
            texts(
                &rewritten(&address("/dns4/node.example/tcp/1"), Some(Ok(found(&both)))).unwrap()
            ),
            ["/ip4/192.0.2.7/tcp/1"]
        );
        assert_eq!(
            texts(
                &rewritten(&address("/dns6/node.example/tcp/1"), Some(Ok(found(&both)))).unwrap()
            ),
            ["/ip6/2001:db8::7/tcp/1"]
        );
    }

    #[test]
    fn a_name_that_resolves_to_no_address_of_its_family_is_a_connect_failure() {
        let error = rewritten(
            &address("/dns6/node.example/tcp/1"),
            Some(Ok(found(&["192.0.2.7"]))),
        )
        .unwrap_err();
        assert!(matches!(error, TransportError::Connect(_)), "{error:?}");
        let error =
            rewritten(&address("/dns/node.example/tcp/1"), Some(Ok(found(&[])))).unwrap_err();
        assert!(matches!(error, TransportError::Connect(_)), "{error:?}");
    }

    #[test]
    fn a_failed_lookup_is_a_connect_failure_with_its_cause() {
        let lookup = Some(Err(io::Error::from(io::ErrorKind::TimedOut)));
        let error = rewritten(&address("/dns/node.example/tcp/1"), lookup).unwrap_err();
        assert!(matches!(error, TransportError::Connect(_)), "{error:?}");
        assert!(error.source().is_some());
    }

    /// The `DestinationRefused` cause of a refusal, which fails the test for any other error.
    fn refused_address(error: &TransportError) -> IpAddr {
        let TransportError::Connect(cause) = error else {
            panic!("a refused destination is a connect failure: {error:?}");
        };
        cause
            .inner()
            .downcast_ref::<DestinationRefused>()
            .unwrap_or_else(|| panic!("the cause is a refused destination: {error:?}"))
            .address()
    }

    #[test]
    fn a_name_with_a_meaningless_address_among_its_answers_is_refused_with_the_typed_cause() {
        // The rule on each address is in `pigeon-sdk`; here the one address of two decides.
        let error = rewritten(
            &address("/dns/node.example/tcp/1"),
            Some(Ok(found(&["192.0.2.7", "0.0.0.0"]))),
        )
        .unwrap_err();
        assert_eq!(
            refused_address(&error),
            "0.0.0.0".parse::<IpAddr>().unwrap()
        );
    }

    #[test]
    fn an_ip_address_at_the_head_is_checked_and_kept() {
        assert_eq!(
            texts(&rewritten(&address("/ip4/127.0.0.1/tcp/4001"), None).unwrap()),
            ["/ip4/127.0.0.1/tcp/4001"]
        );
        assert_eq!(
            texts(&rewritten(&address("/ip6/::1/tcp/4001"), None).unwrap()),
            ["/ip6/::1/tcp/4001"]
        );
        for refused in ["/ip4/0.0.0.0/tcp/4001", "/ip6/::/tcp/4001"] {
            let error = rewritten(&address(refused), None).unwrap_err();
            let _ = refused_address(&error);
        }
    }

    #[test]
    fn what_follows_the_head_is_kept() {
        let dialled = rewritten(
            &address("/dns/node.example/udp/4001/quic-v1"),
            Some(Ok(found(&["192.0.2.7"]))),
        )
        .unwrap();
        assert_eq!(texts(&dialled), ["/ip4/192.0.2.7/udp/4001/quic-v1"]);
    }

    #[test]
    fn an_address_that_starts_with_no_name_and_no_ip_address_is_left_to_the_transport() {
        assert_eq!(
            texts(&rewritten(&address("/memory/7"), None).unwrap()),
            ["/memory/7"]
        );
    }

    #[tokio::test]
    async fn localhost_resolves_to_a_loopback_address() {
        let dialled = destinations(&address("/dns/localhost/tcp/4001"))
            .await
            .unwrap();
        assert_ne!(dialled.len(), 0);
        for address in &dialled {
            let Some(Protocol::Ip4(_) | Protocol::Ip6(_)) = address.iter().next() else {
                panic!("a resolved address starts with an IP address: {address}");
            };
        }
    }

    #[tokio::test]
    async fn a_name_that_does_not_exist_is_a_connect_failure() {
        // The `.invalid` top-level domain never resolves (RFC 6761).
        let error = destinations(&address("/dns/no-such-node.invalid/tcp/4001"))
            .await
            .unwrap_err();
        assert!(matches!(error, TransportError::Connect(_)), "{error:?}");
    }
}
