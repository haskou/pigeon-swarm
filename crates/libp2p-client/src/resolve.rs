// SPDX-License-Identifier: AGPL-3.0-only
//! The addresses a dial goes to: a node name is looked up at every connection, and every address
//! it resolved to, or that was written as an IP address, is judged before anything is dialled.
//! An address that the person typed ([`Admission::Typed`]) passes
//! [`pigeon_sdk::node_address::check_destination`] only, so it may be at loopback or on the local
//! network. Every other address ([`Admission::WrittenByOther`]) also passes
//! [`pigeon_net::dial_filter::check_dial`] under the client policy. [`DialRule`] is the one place
//! that tells the two apart, and [`dial_policy`] the one mapping from the client setting to the
//! policy. The lookup runs on the blocking pool of the runtime, so it never stalls a task, and its
//! caller bounds it with the connection time limit; the IP addresses checked are the ones dialled,
//! because the client swarm has no DNS transport.

use std::{
    io,
    net::{IpAddr, ToSocketAddrs as _},
    sync::Arc,
};

use libp2p::{Multiaddr, multiaddr::Protocol};
use pigeon_net::dial_filter::{DialPolicy, DialRefused, check_dial};
use pigeon_sdk::{
    error::TransportError,
    node_address::{ThirdPartyAddresses, TypedNodes, check_destination},
};

/// The addresses a name resolved to, or why it gave none.
type Lookup = io::Result<Vec<IpAddr>>;

/// How a dial is judged: by who wrote the address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "a closed pair: every match must name both, so no dial skips the rule"
)]
pub enum Admission {
    /// The person typed this node: only the destinations that no node can be at are refused.
    Typed,
    /// Someone else wrote the address (a contact card, an invitation, a linking code): every
    /// resolved address passes the dial filter under this policy.
    WrittenByOther(DialPolicy),
}

/// The client policy for third-party addresses as the dial filter's policy. The one mapping.
#[must_use]
pub const fn dial_policy(setting: ThirdPartyAddresses) -> DialPolicy {
    match setting {
        ThirdPartyAddresses::PublicOnly => DialPolicy::Public,
        ThirdPartyAddresses::AdmitInternal => DialPolicy::PublicPlusInternal,
    }
}

/// The rule that gives each address its [`Admission`]: the nodes the person typed and the setting
/// for every other address. A connector holds one and has no value without it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DialRule {
    typed: Arc<TypedNodes>,
    third_party: DialPolicy,
}

impl DialRule {
    /// The rule for a person who typed `typed` and chose `setting` for the addresses of others.
    #[must_use]
    pub fn new(typed: TypedNodes, setting: ThirdPartyAddresses) -> Self {
        Self {
            typed: Arc::new(typed),
            third_party: dial_policy(setting),
        }
    }

    /// The admission of a dial of `address`: typed when it is one of the typed nodes, else written
    /// by someone else.
    pub(crate) fn admission(&self, address: &str) -> Admission {
        if self.typed.holds(address) {
            Admission::Typed
        } else {
            Admission::WrittenByOther(self.third_party)
        }
    }
}

/// The addresses to dial for `address`, which has no `/p2p` suffix: for a name at its head, one
/// address for each IP address the name resolves to (`/dns4` and `/dns6` keep their own family);
/// for an IP address at its head, that address; each followed by the rest of `address`. An
/// address that starts with neither is returned as it is, for the transport to refuse, when it is
/// typed, and refused when someone else wrote it.
///
/// # Errors
/// [`TransportError::Connect`] with the cause of a failed lookup, of a lookup with no usable
/// address, of a [`pigeon_sdk::node_address::DestinationRefused`] when any address is not a place
/// a node can be, or of a [`DialRefused`] when `admission` is `WrittenByOther` and any address is
/// outside the policy.
pub(crate) async fn destinations(
    address: &Multiaddr,
    admission: Admission,
) -> Result<Vec<Multiaddr>, TransportError> {
    let lookup = match address.iter().next() {
        Some(Protocol::Dns(name) | Protocol::Dns4(name) | Protocol::Dns6(name)) => {
            Some(look_up(name.into_owned()).await)
        }
        _ => None,
    };
    rewritten(address, lookup, admission)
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
    admission: Admission,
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
        _ => return unresolved(address, admission),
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
            let resolved: Multiaddr = std::iter::once(head).chain(rest.iter().cloned()).collect();
            judged(resolved, admission)
        })
        .collect()
}

/// `resolved` when `admission` lets it be dialled: a typed address always, any other when the
/// dial filter admits it under its policy. The one judging step.
fn judged(resolved: Multiaddr, admission: Admission) -> Result<Multiaddr, TransportError> {
    if let Admission::WrittenByOther(policy) = admission {
        check_dial(&resolved, policy).map_err(TransportError::connect)?;
    }
    Ok(resolved)
}

/// The answer for an address that starts with neither a name nor an IP address: the transport
/// refuses a typed one; an address that someone else wrote is refused here, because it names no
/// host and port that the filter can judge.
fn unresolved(address: &Multiaddr, admission: Admission) -> Result<Vec<Multiaddr>, TransportError> {
    match admission {
        Admission::Typed => Ok(vec![address.clone()]),
        Admission::WrittenByOther(_) => Err(TransportError::connect(DialRefused::NoHostAndPort)),
    }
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

    /// The addresses to dial for a node the person typed.
    fn typed(
        address: &Multiaddr,
        lookup: Option<Lookup>,
    ) -> Result<Vec<Multiaddr>, TransportError> {
        rewritten(address, lookup, Admission::Typed)
    }

    /// The addresses to dial for a node that someone else wrote, under `setting`.
    fn written_by_other(
        text: &str,
        lookup: Option<Lookup>,
        setting: ThirdPartyAddresses,
    ) -> Result<Vec<Multiaddr>, TransportError> {
        rewritten(
            &address(text),
            lookup,
            Admission::WrittenByOther(dial_policy(setting)),
        )
    }

    fn texts(addresses: &[Multiaddr]) -> Vec<String> {
        addresses.iter().map(ToString::to_string).collect()
    }

    #[test]
    fn a_name_is_replaced_by_each_address_it_resolved_to() {
        let dialled = typed(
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
            texts(&typed(&address("/dns4/node.example/tcp/1"), Some(Ok(found(&both)))).unwrap()),
            ["/ip4/192.0.2.7/tcp/1"]
        );
        assert_eq!(
            texts(&typed(&address("/dns6/node.example/tcp/1"), Some(Ok(found(&both)))).unwrap()),
            ["/ip6/2001:db8::7/tcp/1"]
        );
    }

    #[test]
    fn a_name_that_resolves_to_no_address_of_its_family_is_a_connect_failure() {
        let error = typed(
            &address("/dns6/node.example/tcp/1"),
            Some(Ok(found(&["192.0.2.7"]))),
        )
        .unwrap_err();
        assert!(matches!(error, TransportError::Connect(_)), "{error:?}");
        let error = typed(&address("/dns/node.example/tcp/1"), Some(Ok(found(&[])))).unwrap_err();
        assert!(matches!(error, TransportError::Connect(_)), "{error:?}");
    }

    #[test]
    fn a_failed_lookup_is_a_connect_failure_with_its_cause() {
        let lookup = Some(Err(io::Error::from(io::ErrorKind::TimedOut)));
        let error = typed(&address("/dns/node.example/tcp/1"), lookup).unwrap_err();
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
        let error = typed(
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
            texts(&typed(&address("/ip4/127.0.0.1/tcp/4001"), None).unwrap()),
            ["/ip4/127.0.0.1/tcp/4001"]
        );
        assert_eq!(
            texts(&typed(&address("/ip6/::1/tcp/4001"), None).unwrap()),
            ["/ip6/::1/tcp/4001"]
        );
        for refused in ["/ip4/0.0.0.0/tcp/4001", "/ip6/::/tcp/4001"] {
            let error = typed(&address(refused), None).unwrap_err();
            let _ = refused_address(&error);
        }
    }

    #[test]
    fn what_follows_the_head_is_kept() {
        let dialled = typed(
            &address("/dns/node.example/udp/4001/quic-v1"),
            Some(Ok(found(&["192.0.2.7"]))),
        )
        .unwrap();
        assert_eq!(texts(&dialled), ["/ip4/192.0.2.7/udp/4001/quic-v1"]);
    }

    #[test]
    fn an_address_that_starts_with_no_name_and_no_ip_address_is_left_to_the_transport() {
        assert_eq!(
            texts(&typed(&address("/memory/7"), None).unwrap()),
            ["/memory/7"]
        );
    }

    #[tokio::test]
    async fn localhost_resolves_to_a_loopback_address() {
        let dialled = destinations(&address("/dns/localhost/tcp/4001"), Admission::Typed)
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
        let error = destinations(
            &address("/dns/no-such-node.invalid/tcp/4001"),
            Admission::Typed,
        )
        .await
        .unwrap_err();
        assert!(matches!(error, TransportError::Connect(_)), "{error:?}");
    }

    use ThirdPartyAddresses::{AdmitInternal, PublicOnly};

    /// The `DialRefused` cause of a refusal, which fails the test for any other error.
    fn dial_refusal(error: &TransportError) -> DialRefused {
        let TransportError::Connect(cause) = error else {
            panic!("a refused dial is a connect failure: {error:?}");
        };
        *cause
            .inner()
            .downcast_ref::<DialRefused>()
            .unwrap_or_else(|| panic!("the cause is a dial refusal: {error:?}"))
    }

    #[test]
    fn a_name_someone_else_wrote_that_resolves_to_loopback_is_refused_under_both_settings() {
        for setting in [PublicOnly, AdmitInternal] {
            let error = written_by_other(
                "/dns/node.example/tcp/4001",
                Some(Ok(found(&["127.0.0.1"]))),
                setting,
            )
            .unwrap_err();
            assert!(
                matches!(dial_refusal(&error), DialRefused::Class(_)),
                "{error:?}"
            );
        }
    }

    #[test]
    fn a_name_someone_else_wrote_that_resolves_to_a_lan_address_is_refused_under_public_only() {
        let error = written_by_other(
            "/dns/node.example/tcp/4001",
            Some(Ok(found(&["192.168.1.1"]))),
            PublicOnly,
        )
        .unwrap_err();
        assert!(
            matches!(dial_refusal(&error), DialRefused::Range(_)),
            "{error:?}"
        );
    }

    #[test]
    fn a_lan_address_someone_else_wrote_is_admitted_under_admit_internal() {
        let dialled = written_by_other(
            "/dns/node.example/tcp/4001",
            Some(Ok(found(&["192.168.1.1"]))),
            AdmitInternal,
        )
        .unwrap();
        assert_eq!(texts(&dialled), ["/ip4/192.168.1.1/tcp/4001"]);
    }

    #[test]
    fn one_refused_address_among_the_answers_refuses_the_dial() {
        let error = written_by_other(
            "/dns/node.example/tcp/4001",
            Some(Ok(found(&["8.8.8.8", "127.0.0.1"]))),
            AdmitInternal,
        )
        .unwrap_err();
        assert!(
            matches!(dial_refusal(&error), DialRefused::Class(_)),
            "{error:?}"
        );
    }

    #[test]
    fn a_public_address_someone_else_wrote_is_admitted_whether_a_name_or_an_ip_gave_it() {
        let by_name = written_by_other(
            "/dns/node.example/tcp/4001/quic-v1",
            Some(Ok(found(&["8.8.8.8"]))),
            PublicOnly,
        )
        .unwrap();
        let by_ip = written_by_other("/ip4/8.8.8.8/tcp/4001", None, PublicOnly).unwrap();
        assert_eq!(texts(&by_name), ["/ip4/8.8.8.8/tcp/4001/quic-v1"]);
        assert_eq!(texts(&by_ip), ["/ip4/8.8.8.8/tcp/4001"]);
    }

    #[test]
    fn an_ip_address_someone_else_wrote_at_loopback_or_on_the_lan_is_refused() {
        for text in [
            "/ip4/127.0.0.1/tcp/4001",
            "/ip6/::1/tcp/4001",
            "/ip4/192.168.1.1/tcp/4001",
        ] {
            let error = written_by_other(text, None, PublicOnly).unwrap_err();
            let _ = dial_refusal(&error);
        }
    }

    #[test]
    fn a_name_a_person_typed_keeps_loopback_and_the_lan() {
        for ip in ["127.0.0.1", "192.168.1.1"] {
            let dialled = typed(
                &address("/dns/node.example/tcp/4001"),
                Some(Ok(found(&[ip]))),
            )
            .unwrap();
            assert_eq!(texts(&dialled), [format!("/ip4/{ip}/tcp/4001")]);
        }
    }

    #[test]
    fn an_address_someone_else_wrote_with_neither_a_name_nor_an_ip_head_is_refused() {
        let error = written_by_other("/memory/7", None, PublicOnly).unwrap_err();
        assert_eq!(dial_refusal(&error), DialRefused::NoHostAndPort);
    }

    #[test]
    fn the_destinations_a_node_cannot_be_at_are_refused_for_every_admission() {
        let lookup = || Some(Ok(found(&["0.0.0.0"])));
        let typed_error = typed(&address("/dns/node.example/tcp/1"), lookup()).unwrap_err();
        let _ = refused_address(&typed_error);
        let other = rewritten(
            &address("/dns/node.example/tcp/1"),
            lookup(),
            Admission::WrittenByOther(DialPolicy::Public),
        )
        .unwrap_err();
        let _ = refused_address(&other);
    }

    #[test]
    fn the_setting_maps_to_the_policy_that_admits_the_internal_ranges_or_not() {
        assert_eq!(dial_policy(PublicOnly), DialPolicy::Public);
        assert_eq!(dial_policy(AdmitInternal), DialPolicy::PublicPlusInternal);
    }

    #[test]
    fn the_rule_admits_a_typed_address_as_typed_and_any_other_as_written_by_other() {
        const NODE: &str = "12D3KooWDpJ7As7BWAwRMfu1VU2WCvtNk4UufnuMtMkNfbPcwVXr";
        let typed_text = format!("/dns/localhost/tcp/4001/p2p/{NODE}");
        let rule = DialRule::new(TypedNodes::new([typed_text.as_str()]), AdmitInternal);

        assert_eq!(rule.admission(&typed_text), Admission::Typed);
        assert_eq!(
            rule.admission(&format!("/dns/localhost/tcp/4002/p2p/{NODE}")),
            Admission::WrittenByOther(DialPolicy::PublicPlusInternal)
        );
        assert_eq!(
            DialRule::new(TypedNodes::default(), PublicOnly).admission(&typed_text),
            Admission::WrittenByOther(DialPolicy::Public)
        );
    }
}
