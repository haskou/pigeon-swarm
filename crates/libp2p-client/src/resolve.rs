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
//!
//! Every failure is classified where it arises: a failed lookup, a refused destination (the
//! destination rule or the dial filter) and the dial errors that name a refused connection or
//! another node id are each a [`ConnectFailure`], wrapped by [`TransportError::connect`]. A state
//! carries nothing of the lookup answer or of the dial error, so no resolved address leaves this
//! module in an error.

use std::{
    io,
    net::{IpAddr, ToSocketAddrs as _},
    sync::Arc,
};

use libp2p::{Multiaddr, multiaddr::Protocol};
use libp2p::{TransportError as LibTransportError, swarm::DialError};
use pigeon_net::dial_filter::{DialPolicy, check_dial};
use pigeon_sdk::{
    error::TransportError,
    node_address::{ConnectFailure, ThirdPartyAddresses, TypedNodes, check_destination},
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
/// [`TransportError::Connect`] with [`ConnectFailure::DnsLookupFailed`] for a failed lookup or one
/// with no usable address, and with [`ConnectFailure::DestinationRefused`] when any address is not
/// a place a node can be, or when `admission` is `WrittenByOther` and any address is outside the
/// policy.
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
        (Some(Protocol::Dns(_)), Some(lookup)) => lookup.map_err(|_| lookup_failed())?,
        (Some(Protocol::Dns4(_)), Some(lookup)) => lookup
            .map_err(|_| lookup_failed())?
            .into_iter()
            .filter(IpAddr::is_ipv4)
            .collect(),
        (Some(Protocol::Dns6(_)), Some(lookup)) => lookup
            .map_err(|_| lookup_failed())?
            .into_iter()
            .filter(IpAddr::is_ipv6)
            .collect(),
        (Some(Protocol::Ip4(ip)), _) => vec![IpAddr::V4(ip)],
        (Some(Protocol::Ip6(ip)), _) => vec![IpAddr::V6(ip)],
        _ => return unresolved(address, admission),
    };
    if found.is_empty() {
        return Err(lookup_failed());
    }
    let rest: Vec<Protocol<'_>> = parts.collect();
    found
        .into_iter()
        .map(|ip| {
            check_destination(ip).map_err(|_| destination_refused())?;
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
        check_dial(&resolved, policy).map_err(|_| destination_refused())?;
    }
    Ok(resolved)
}

/// The answer for an address that starts with neither a name nor an IP address: the transport
/// refuses a typed one; an address that someone else wrote is refused here, because it names no
/// host and port that the filter can judge.
fn unresolved(address: &Multiaddr, admission: Admission) -> Result<Vec<Multiaddr>, TransportError> {
    match admission {
        Admission::Typed => Ok(vec![address.clone()]),
        Admission::WrittenByOther(_) => Err(destination_refused()),
    }
}

/// The failure of a name that could not be looked up or gave no usable address.
fn lookup_failed() -> TransportError {
    TransportError::connect(ConnectFailure::DnsLookupFailed)
}

/// The failure of an address that no dial may go to.
fn destination_refused() -> TransportError {
    TransportError::connect(ConnectFailure::DestinationRefused)
}

/// The failure of a dial that the swarm reported: the state that the dial error names, and the
/// error whole when it names none.
pub(crate) fn dial_failure(error: DialError) -> TransportError {
    match dial_state(&error) {
        Some(state) => TransportError::connect(state),
        None => TransportError::connect(error),
    }
}

/// The state that `error` names: another node id answered, or every address that was dialled
/// refused the connection.
fn dial_state(error: &DialError) -> Option<ConnectFailure> {
    if matches!(error, DialError::WrongPeerId { .. }) {
        Some(ConnectFailure::NodeIdChanged)
    } else if is_refused(error) {
        Some(ConnectFailure::ConnectionRefused)
    } else {
        None
    }
}

/// Whether `error` is a dial where every address answered `ConnectionRefused` (an operating
/// system refusal, not a timeout, a reset or a failed handshake). One address that failed
/// another way makes it no refusal.
pub(crate) fn is_refused(error: &DialError) -> bool {
    let DialError::Transport(attempts) = error else {
        return false;
    };
    !attempts.is_empty()
        && attempts.iter().all(|(_, attempt)| {
            matches!(attempt, LibTransportError::Other(cause) if refused_by_the_system(cause))
        })
}

/// Whether `cause`, the error of one dial of the transport, is the refusal of the operating
/// system. The libp2p transport boxes its error as `io::Error::other(..)` around nested
/// `Either` values whose inner error is reachable by no `source()` and by no type that this
/// crate can name, so the kind of the system error survives in the debug text of the std error
/// (`kind: ConnectionRefused`) and nowhere else. The real refused dial of
/// `transport::tests` and the one of `tests/it` fail if a libp2p upgrade changes that shape.
fn refused_by_the_system(cause: &io::Error) -> bool {
    cause.kind() == io::ErrorKind::ConnectionRefused
        || format!("{cause:?}").contains("kind: ConnectionRefused")
}

#[cfg(test)]
mod tests {
    use libp2p::PeerId;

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

    /// The state that the failure carries, which fails the test for any other error.
    fn state(error: &TransportError) -> ConnectFailure {
        ConnectFailure::of(error).unwrap_or_else(|| panic!("the failure has no state: {error:?}"))
    }

    #[test]
    fn a_name_that_resolves_to_no_address_of_its_family_is_a_failed_lookup() {
        let error = typed(
            &address("/dns6/node.example/tcp/1"),
            Some(Ok(found(&["192.0.2.7"]))),
        )
        .unwrap_err();
        assert_eq!(state(&error), ConnectFailure::DnsLookupFailed);
        let error = typed(&address("/dns/node.example/tcp/1"), Some(Ok(found(&[])))).unwrap_err();
        assert_eq!(state(&error), ConnectFailure::DnsLookupFailed);
    }

    #[test]
    fn an_injected_lookup_error_is_a_failed_lookup_whatever_its_kind_and_whatever_the_family() {
        for kind in [io::ErrorKind::NotFound, io::ErrorKind::TimedOut] {
            for head in ["dns", "dns4", "dns6"] {
                let lookup = Some(Err(io::Error::from(kind)));
                let error =
                    typed(&address(&format!("/{head}/node.example/tcp/1")), lookup).unwrap_err();
                assert_eq!(
                    state(&error),
                    ConnectFailure::DnsLookupFailed,
                    "{head} {kind}"
                );
            }
        }
    }

    #[test]
    fn a_failed_lookup_keeps_nothing_of_the_resolver_error() {
        let lookup = Some(Err(io::Error::other(
            "lookup of node.example failed at 10.9.8.7",
        )));
        let error = typed(&address("/dns/node.example/tcp/1"), lookup).unwrap_err();
        let shown = format!("{error:?} {error}");
        assert!(
            !shown.contains("10.9.8.7") && !shown.contains("node.example"),
            "{shown}"
        );
    }

    #[test]
    fn a_name_with_a_meaningless_address_among_its_answers_is_a_refused_destination() {
        // The rule on each address is in `pigeon-sdk`; here the one address of two decides.
        let error = typed(
            &address("/dns/node.example/tcp/1"),
            Some(Ok(found(&["192.0.2.7", "0.0.0.0"]))),
        )
        .unwrap_err();
        assert_eq!(state(&error), ConnectFailure::DestinationRefused);
        let shown = format!("{error:?} {error}");
        assert!(!shown.contains("0.0.0.0"), "{shown}");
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
            assert_eq!(state(&error), ConnectFailure::DestinationRefused);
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

    #[test]
    fn a_name_someone_else_wrote_that_resolves_to_loopback_is_refused_under_both_settings() {
        for setting in [PublicOnly, AdmitInternal] {
            let error = written_by_other(
                "/dns/node.example/tcp/4001",
                Some(Ok(found(&["127.0.0.1"]))),
                setting,
            )
            .unwrap_err();
            assert_eq!(state(&error), ConnectFailure::DestinationRefused);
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
        assert_eq!(state(&error), ConnectFailure::DestinationRefused);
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
        assert_eq!(state(&error), ConnectFailure::DestinationRefused);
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
            assert_eq!(state(&error), ConnectFailure::DestinationRefused);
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
        assert_eq!(state(&error), ConnectFailure::DestinationRefused);
    }

    #[test]
    fn the_destinations_a_node_cannot_be_at_are_refused_for_every_admission() {
        let lookup = || Some(Ok(found(&["0.0.0.0"])));
        let typed_error = typed(&address("/dns/node.example/tcp/1"), lookup()).unwrap_err();
        assert_eq!(state(&typed_error), ConnectFailure::DestinationRefused);
        let other = rewritten(
            &address("/dns/node.example/tcp/1"),
            lookup(),
            Admission::WrittenByOther(DialPolicy::Public),
        )
        .unwrap_err();
        assert_eq!(state(&other), ConnectFailure::DestinationRefused);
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

    /// The error of a refused connection as the libp2p transport reports it: the system error
    /// boxed inside another `io::Error`. The refusal is a real one, so the shape is the one of
    /// every system.
    fn boxed_system_refusal() -> io::Error {
        let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = free.local_addr().unwrap();
        drop(free);
        let refused = std::net::TcpStream::connect(port);
        io::Error::other(refused.expect_err("nothing listens on the port that was just freed"))
    }

    fn refused_attempt(port: u16) -> (Multiaddr, LibTransportError<io::Error>) {
        (
            address(&format!("/ip4/127.0.0.1/tcp/{port}")),
            LibTransportError::Other(boxed_system_refusal()),
        )
    }

    #[test]
    fn a_dial_where_every_address_refused_is_a_refused_connection() {
        let error = DialError::Transport(vec![refused_attempt(1), refused_attempt(2)]);
        assert_eq!(
            state(&dial_failure(error)),
            ConnectFailure::ConnectionRefused
        );
    }

    #[test]
    fn a_dial_where_one_address_failed_another_way_is_no_refused_connection() {
        let reset = (
            address("/ip4/127.0.0.1/tcp/3"),
            LibTransportError::Other(io::Error::from(io::ErrorKind::ConnectionReset)),
        );
        let unsupported = (
            address("/memory/3"),
            LibTransportError::MultiaddrNotSupported(address("/memory/3")),
        );
        for other in [reset, unsupported] {
            let error = DialError::Transport(vec![refused_attempt(1), other]);
            assert!(!is_refused(&error));
            let failure = dial_failure(error);
            assert_eq!(ConnectFailure::of(&failure), None, "{failure:?}");
        }
    }

    #[test]
    fn a_system_refusal_that_the_transport_did_not_box_is_a_refused_connection_too() {
        let plain = LibTransportError::Other(io::Error::from(io::ErrorKind::ConnectionRefused));
        assert!(is_refused(&DialError::Transport(vec![(
            address("/ip4/127.0.0.1/tcp/1"),
            plain
        )])));
    }

    #[test]
    fn a_dial_with_no_attempt_and_every_other_dial_error_is_no_refused_connection() {
        assert!(!is_refused(&DialError::Transport(Vec::new())));
        assert!(!is_refused(&DialError::NoAddresses));
        assert!(!is_refused(&DialError::Aborted));
    }

    #[test]
    fn another_node_id_than_the_one_dialled_is_its_own_state() {
        let error = DialError::WrongPeerId {
            obtained: PeerId::random(),
            address: address("/ip4/127.0.0.1/tcp/4001"),
        };
        let failure = dial_failure(error);
        assert_eq!(state(&failure), ConnectFailure::NodeIdChanged);
        let shown = format!("{failure:?} {failure}");
        assert!(!shown.contains("127.0.0.1"), "{shown}");
    }

    #[test]
    fn a_dial_error_that_names_no_state_stays_whole_as_the_cause() {
        let TransportError::Connect(cause) = dial_failure(DialError::Aborted) else {
            panic!("a failed dial is a connect failure");
        };
        assert!(matches!(
            cause.inner().downcast_ref::<DialError>(),
            Some(DialError::Aborted)
        ));
    }
}
