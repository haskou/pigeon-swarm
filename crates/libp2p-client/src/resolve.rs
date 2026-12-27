// SPDX-License-Identifier: AGPL-3.0-only
//! The addresses a dial goes to: a node name is looked up at every connection, and every address
//! it resolved to, or that was written as an IP address, is judged before anything is dialled.
//! An address that the person typed ([`Admission::Typed`]) passes
//! [`pigeon_sdk::node_address::check_destination`] only, so it may be at loopback or on the local
//! network. Every other address ([`Admission::WrittenByOther`]) also passes
//! [`pigeon_net::dial_filter::check_dial`] under the policy of the client setting
//! ([`dial_policy`]); one that is refused is never dialled, but may lead to the typed address of
//! the same node (`destinations`). [`DialRule`] is the one place that tells the two apart. The
//! lookup runs on the blocking pool, so it never stalls a task, and its caller bounds it; the IP
//! addresses checked are the ones dialled, because the client swarm has no DNS transport.
//!
//! Every failure is classified where it arises. A failed lookup, a refused destination, a refused
//! connection and another node id are each a [`ConnectFailure`], and every other dial error is an
//! `UnnamedDialFailure`, the kind alone (`dial_failure`). Neither keeps anything of the lookup
//! answer or of the dial error, so no resolved address leaves this module in an error.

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

use crate::transport::without_peer;

/// The addresses a name resolved to, or why it gave none.
type Lookup = io::Result<Vec<IpAddr>>;

/// How a dial is judged: by who wrote the address.
#[derive(Debug, Clone, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "a closed pair: every match must name both, so no dial skips the rule"
)]
pub enum Admission {
    /// The person typed this node: only the destinations that no node can be at are refused.
    Typed,
    /// Someone else wrote the address (a contact card, an invitation, a linking code): every
    /// resolved address passes the dial filter under `policy`.
    WrittenByOther {
        /// The policy of the dial filter for the address.
        policy: DialPolicy,
        /// The address that the person typed for the same node, without its `/p2p` id: where the
        /// dial goes when `policy` refuses the address, and only then. `None` when the address
        /// names another node, when more than one node is typed, and for a linking code.
        own_node: Option<Multiaddr>,
    },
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
    /// by someone else, with the typed address of the node when `address` names the one typed
    /// node ([`TypedNodes::only_node_named_by`]).
    pub(crate) fn admission(&self, address: &str) -> Admission {
        if self.typed.holds(address) {
            Admission::Typed
        } else {
            Admission::WrittenByOther {
                policy: self.third_party,
                own_node: self.typed.only_node_named_by(address).map(without_peer),
            }
        }
    }

    /// The admission of the dial of the address in a linking code: the one of
    /// [`DialRule::admission`], with no typed address to go to after a refusal.
    pub(crate) fn linking_code_admission(&self, address: &str) -> Admission {
        match self.admission(address) {
            Admission::Typed => Admission::Typed,
            Admission::WrittenByOther { policy, .. } => Admission::WrittenByOther {
                policy,
                own_node: None,
            },
        }
    }
}

/// The addresses to dial for `address`, which has no `/p2p` suffix, under `admission`. When the
/// filter refuses an address that someone else wrote and the admission holds the typed address of
/// that node, they are the ones of the typed address, and a failure is the one of the typed
/// address. An address that the filter admits is dialled as written, also when it names the typed
/// node: a dial that does not come would tell its author which node the person uses.
///
/// # Errors
/// As [`resolved`].
pub(crate) async fn destinations(
    address: &Multiaddr,
    admission: Admission,
) -> Result<Vec<Multiaddr>, TransportError> {
    let found = resolved(address, &admission).await;
    let refused = found
        .as_ref()
        .is_err_and(|error| ConnectFailure::of(error) == Some(ConnectFailure::DestinationRefused));
    match admission {
        Admission::WrittenByOther {
            own_node: Some(own_node),
            ..
        } if refused => resolved(&own_node, &Admission::Typed).await,
        Admission::Typed | Admission::WrittenByOther { .. } => found,
    }
}

/// The addresses that `address` itself leads to: for a name at its head, one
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
async fn resolved(
    address: &Multiaddr,
    admission: &Admission,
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

/// The pure half of [`resolved`]: `lookup` is the answer for the name at the head of
/// `address`, `None` when the head is no name.
fn rewritten(
    address: &Multiaddr,
    lookup: Option<Lookup>,
    admission: &Admission,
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
fn judged(resolved: Multiaddr, admission: &Admission) -> Result<Multiaddr, TransportError> {
    if let Admission::WrittenByOther { policy, .. } = admission {
        check_dial(&resolved, *policy).map_err(|_| destination_refused())?;
    }
    Ok(resolved)
}

/// The answer for an address that starts with neither a name nor an IP address: the transport
/// refuses a typed one; an address that someone else wrote is refused here, because it names no
/// host and port that the filter can judge.
fn unresolved(
    address: &Multiaddr,
    admission: &Admission,
) -> Result<Vec<Multiaddr>, TransportError> {
    match admission {
        Admission::Typed => Ok(vec![address.clone()]),
        Admission::WrittenByOther { .. } => Err(destination_refused()),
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

/// The kind of a failed dial that no [`ConnectFailure`] names. It is the whole cause that a caller
/// gets: the dial error holds the addresses that were dialled and the text of other libraries, so
/// it is read here and dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(crate) enum UnnamedDialFailure {
    /// No address gave a connection, and not every one of them refused it.
    #[error("no address of the node gave a connection")]
    Transport,
    /// Something answered at an address, and the handshake with it failed.
    #[error("the handshake with the node failed")]
    Handshake,
    /// A limit of the client's own swarm denied the connection.
    #[error("a limit of this client denied the connection")]
    Limit,
    /// The swarm did not start the dial, or it dropped the dial before an address answered.
    #[error("the connection attempt was not carried out")]
    NotCarriedOut,
}

/// The failure of a dial that the swarm reported, at once or later: the one place that
/// classifies a dial error. The error itself is dropped, because it holds the dialled addresses.
pub(crate) fn dial_failure(error: DialError) -> TransportError {
    let kind = match error {
        DialError::WrongPeerId { .. } => {
            return TransportError::connect(ConnectFailure::NodeIdChanged);
        }
        DialError::Transport(attempts) if all_refused(&attempts) => {
            return TransportError::connect(ConnectFailure::ConnectionRefused);
        }
        DialError::Transport(attempts) if attempts.iter().any(another_node_answered) => {
            return TransportError::connect(ConnectFailure::NodeIdChanged);
        }
        DialError::Transport(attempts) if attempts.iter().any(failed_in_the_handshake) => {
            UnnamedDialFailure::Handshake
        }
        DialError::Transport(_) => UnnamedDialFailure::Transport,
        DialError::LocalPeerId { .. } => UnnamedDialFailure::Handshake,
        DialError::Denied { .. } => UnnamedDialFailure::Limit,
        DialError::NoAddresses | DialError::DialPeerConditionFalse(_) | DialError::Aborted => {
            UnnamedDialFailure::NotCarriedOut
        }
    };
    TransportError::connect(kind)
}

/// One address of a dial and why it gave no connection.
type Attempt = (Multiaddr, LibTransportError<io::Error>);

/// Whether every address answered `ConnectionRefused` (an operating system refusal, not a
/// timeout, a reset or a failed handshake). One address that failed another way makes it no
/// refusal.
fn all_refused(attempts: &[Attempt]) -> bool {
    !attempts.is_empty()
        && attempts.iter().all(|(_, attempt)| {
            matches!(attempt, LibTransportError::Other(cause) if refused_by_the_system(cause))
        })
}

/// The error of a QUIC dial at which another node answered than the one it named: the refusal of
/// the certificate by this end. The verifier of libp2p uses this kind for nothing else, and the
/// same refusal by the other end starts with `aborted by peer: `.
const ANOTHER_NODE_OVER_QUIC: &str = "the cryptographic handshake failed: error 49: \
     invalid peer certificate: ApplicationVerificationFailure";

/// Whether another node than the dialled one answered at the address of this attempt. Over TCP
/// the swarm compares the ids after the handshake ([`DialError::WrongPeerId`]); over QUIC the
/// handshake itself fails, and only its text tells why. The whole text is compared, because the
/// other end chooses a part of the texts that report its own refusals.
fn another_node_answered((_, attempt): &Attempt) -> bool {
    matches!(attempt, LibTransportError::Other(cause)
        if cause.to_string() == ANOTHER_NODE_OVER_QUIC)
}

/// Whether a connection was made at the address of this attempt and its handshake failed. The
/// error type is as unreachable as the one of [`refused_by_the_system`], so the two texts of
/// `libp2p_core::UpgradeError` tell it. A text that changes only makes the kind less exact.
fn failed_in_the_handshake((_, attempt): &Attempt) -> bool {
    matches!(attempt, LibTransportError::Other(cause)
        if matches!(cause.to_string().as_str(), "Multistream select failed" | "Handshake failed"))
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
    use libp2p::{
        PeerId,
        futures::StreamExt as _,
        swarm::{
            ConnectionDenied, SwarmEvent,
            dial_opts::{DialOpts, PeerCondition},
        },
    };
    use pigeon_crypto::clock::timeout;
    use pigeon_net::mailbox_v1::MailboxV1ClientCodec;
    use pigeon_platform::timer::TokioTimer;

    use super::*;
    use crate::{
        offer::mailbox_offer,
        transport::{OPERATION_TIMEOUT, build_swarm},
    };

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
        rewritten(address, lookup, &Admission::Typed)
    }

    /// The admission of an address that someone else wrote, under `setting`, with the typed
    /// address `own_node` of the same node.
    fn by_other(setting: ThirdPartyAddresses, own_node: Option<&str>) -> Admission {
        Admission::WrittenByOther {
            policy: dial_policy(setting),
            own_node: own_node.map(address),
        }
    }

    /// The addresses to dial for a node that someone else wrote, under `setting`.
    fn written_by_other(
        text: &str,
        lookup: Option<Lookup>,
        setting: ThirdPartyAddresses,
    ) -> Result<Vec<Multiaddr>, TransportError> {
        rewritten(&address(text), lookup, &by_other(setting, None))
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
            &by_other(PublicOnly, None),
        )
        .unwrap_err();
        assert_eq!(state(&other), ConnectFailure::DestinationRefused);
    }

    #[test]
    fn the_setting_maps_to_the_policy_that_admits_the_internal_ranges_or_not() {
        assert_eq!(dial_policy(PublicOnly), DialPolicy::Public);
        assert_eq!(dial_policy(AdmitInternal), DialPolicy::PublicPlusInternal);
    }

    const NODE: &str = "12D3KooWDpJ7As7BWAwRMfu1VU2WCvtNk4UufnuMtMkNfbPcwVXr";
    const OTHER_NODE: &str = "12D3KooWRwiPkkrH7V9ycCazhdbHNfuDiXaEHaSvCDnoKoyPRX6h";

    #[test]
    fn the_rule_admits_a_typed_address_as_typed_and_any_other_as_written_by_other() {
        let typed_text = format!("/dns/localhost/tcp/4001/p2p/{NODE}");
        let rule = DialRule::new(TypedNodes::new([typed_text.as_str()]), AdmitInternal);

        assert_eq!(rule.admission(&typed_text), Admission::Typed);
        assert_eq!(
            rule.admission(&format!("/dns/localhost/tcp/4001/p2p/{OTHER_NODE}")),
            by_other(AdmitInternal, None)
        );
        assert_eq!(
            DialRule::new(TypedNodes::default(), PublicOnly).admission(&typed_text),
            by_other(PublicOnly, None)
        );
    }

    #[test]
    fn another_spelling_of_the_typed_node_carries_the_typed_address_except_in_a_linking_code() {
        let typed_text = format!("/dns/localhost/tcp/4001/p2p/{NODE}");
        let rule = DialRule::new(TypedNodes::new([typed_text.as_str()]), PublicOnly);
        let written = format!("/ip4/127.0.0.1/tcp/4001/p2p/{NODE}");

        assert_eq!(
            rule.admission(&written),
            by_other(PublicOnly, Some("/dns/localhost/tcp/4001"))
        );
        assert_eq!(
            rule.linking_code_admission(&written),
            by_other(PublicOnly, None)
        );
        assert_eq!(rule.linking_code_admission(&typed_text), Admission::Typed);
    }

    /// The addresses dialled for `written` by a person who typed the same node at loopback.
    async fn dialled_beside_the_own_node(
        written: &str,
        setting: ThirdPartyAddresses,
    ) -> Result<Vec<String>, ConnectFailure> {
        let admission = by_other(setting, Some("/ip4/127.0.0.1/tcp/4001"));
        destinations(&address(written), admission)
            .await
            .map(|dialled| texts(&dialled))
            .map_err(|error| state(&error))
    }

    #[tokio::test]
    async fn a_refused_address_of_the_own_node_is_dialled_at_the_typed_address() {
        for written in ["/ip4/192.168.1.1/tcp/4002", "/dns/localhost/tcp/4002"] {
            assert_eq!(
                dialled_beside_the_own_node(written, PublicOnly).await,
                Ok(vec!["/ip4/127.0.0.1/tcp/4001".to_owned()]),
                "{written}"
            );
        }
    }

    /// The author of a card with a public address sees the dial come, whichever node the person
    /// uses.
    #[tokio::test]
    async fn a_public_address_with_the_own_node_id_is_still_dialled() {
        for (written, setting) in [
            ("/ip4/8.8.8.8/tcp/4001", PublicOnly),
            ("/ip4/192.168.1.1/tcp/4001", AdmitInternal),
        ] {
            assert_eq!(
                dialled_beside_the_own_node(written, setting).await,
                Ok(vec![written.to_owned()])
            );
        }
    }

    #[tokio::test]
    async fn a_failed_lookup_of_a_name_with_the_own_node_id_stays_a_failed_lookup() {
        // The `.invalid` top-level domain never resolves (RFC 6761).
        assert_eq!(
            dialled_beside_the_own_node("/dns/no-such-node.invalid/tcp/4001", PublicOnly).await,
            Err(ConnectFailure::DnsLookupFailed)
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
            let failure = dial_failure(DialError::Transport(vec![refused_attempt(1), other]));
            assert_eq!(kind(&failure), Some(UnnamedDialFailure::Transport));
        }
    }

    #[test]
    fn a_system_refusal_that_the_transport_did_not_box_is_a_refused_connection_too() {
        let plain = LibTransportError::Other(io::Error::from(io::ErrorKind::ConnectionRefused));
        let error = DialError::Transport(vec![(address("/ip4/127.0.0.1/tcp/1"), plain)]);
        assert_eq!(
            state(&dial_failure(error)),
            ConnectFailure::ConnectionRefused
        );
    }

    #[test]
    fn a_dial_with_no_attempt_is_no_refused_connection() {
        assert_eq!(
            kind(&dial_failure(DialError::Transport(Vec::new()))),
            Some(UnnamedDialFailure::Transport)
        );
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

    /// The error of a real dial of a random node id at an address of `transport` where another
    /// node listens.
    async fn dial_that_another_node_answers(transport: &str) -> DialError {
        let offer = mailbox_offer(1).unwrap();
        let mut node = build_swarm::<MailboxV1ClientCodec>(&offer).unwrap();
        let mut client = build_swarm::<MailboxV1ClientCodec>(&offer).unwrap();
        node.listen_on(address(transport)).unwrap();
        let at = loop {
            if let SwarmEvent::NewListenAddr { address, .. } = node.select_next_some().await {
                break address;
            }
        };
        let dial = DialOpts::peer_id(PeerId::random()).addresses(vec![at]);
        client.dial(dial.build()).unwrap();
        loop {
            tokio::select! {
                _ = node.select_next_some() => {}
                event = client.select_next_some() => {
                    if let SwarmEvent::OutgoingConnectionError { error, .. } = event {
                        return error;
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn another_node_at_the_address_is_the_same_state_over_tcp_and_over_quic() {
        for transport in ["/ip4/127.0.0.1/tcp/0", "/ip4/127.0.0.1/udp/0/quic-v1"] {
            let dial = dial_that_another_node_answers(transport);
            let error = timeout(&TokioTimer, OPERATION_TIMEOUT, dial).await.unwrap();
            let shown = format!("{transport}: {error:?}");
            assert_eq!(
                ConnectFailure::of(&dial_failure(error)),
                Some(ConnectFailure::NodeIdChanged),
                "{shown}"
            );
        }
    }

    #[test]
    fn another_node_at_one_address_is_a_changed_node_id_whatever_the_other_addresses_did() {
        for other in [refused_attempt(1), failed_attempt("Handshake failed")] {
            let attempts = vec![other, failed_attempt(ANOTHER_NODE_OVER_QUIC)];
            let failure = dial_failure(DialError::Transport(attempts));
            assert_eq!(state(&failure), ConnectFailure::NodeIdChanged);
        }
    }

    #[test]
    fn a_text_that_the_other_end_chose_is_no_changed_node_id() {
        let told = format!("aborted by peer: {ANOTHER_NODE_OVER_QUIC}");
        let failure = dial_failure(DialError::Transport(vec![failed_attempt(&told)]));
        assert_eq!(kind(&failure), Some(UnnamedDialFailure::Transport));
    }

    /// The kind of a dial failure that has no state, `None` for any other cause.
    fn kind(failure: &TransportError) -> Option<UnnamedDialFailure> {
        let TransportError::Connect(cause) = failure else {
            panic!("a failed dial is a connect failure: {failure:?}");
        };
        cause.inner().downcast_ref().copied()
    }

    /// The `Display` and the `Debug` text of `error` and of every source below it.
    fn everything_shown(error: &dyn std::error::Error) -> String {
        std::iter::successors(Some(error), |level| level.source())
            .map(|level| format!("{level} {level:?}\n"))
            .collect::<Vec<_>>()
            .concat()
    }

    /// One attempt at `10.9.8.7` that failed with the text of another library.
    fn failed_attempt(text: &str) -> (Multiaddr, LibTransportError<io::Error>) {
        (
            address("/ip4/10.9.8.7/tcp/4001"),
            LibTransportError::Other(io::Error::other(text)),
        )
    }

    #[test]
    fn a_dial_failure_with_no_state_shows_its_kind_and_no_address_name_or_foreign_text() {
        const FOREIGN: &str = "node.example at 10.9.8.7 is gone";
        let unsupported = address("/ip4/10.9.8.7/udp/4001");
        let cases = [
            (
                DialError::Transport(vec![failed_attempt(FOREIGN)]),
                UnnamedDialFailure::Transport,
            ),
            (
                DialError::Transport(vec![(
                    unsupported.clone(),
                    LibTransportError::MultiaddrNotSupported(unsupported),
                )]),
                UnnamedDialFailure::Transport,
            ),
            (
                DialError::LocalPeerId {
                    address: address("/ip4/10.9.8.7/tcp/4001"),
                },
                UnnamedDialFailure::Handshake,
            ),
            (
                DialError::Denied {
                    cause: ConnectionDenied::new(io::Error::other(FOREIGN)),
                },
                UnnamedDialFailure::Limit,
            ),
        ];
        for (error, expected) in cases {
            let failure = dial_failure(error);
            let shown = everything_shown(&failure);
            assert!(
                !shown.contains("10.9.8.7")
                    && !shown.contains("4001")
                    && !shown.contains("node.example")
                    && !shown.contains("gone"),
                "{shown}"
            );
            assert_eq!(kind(&failure), Some(expected), "{shown}");
        }
    }

    #[test]
    fn a_dial_that_never_ran_is_a_dial_that_was_not_carried_out() {
        for error in [
            DialError::NoAddresses,
            DialError::Aborted,
            DialError::DialPeerConditionFalse(PeerCondition::NotDialing),
        ] {
            assert_eq!(
                kind(&dial_failure(error)),
                Some(UnnamedDialFailure::NotCarriedOut)
            );
        }
    }

    #[test]
    fn a_failed_handshake_at_one_address_is_the_kind_whatever_the_other_addresses_did() {
        // The two texts of `libp2p_core::UpgradeError`; a real one is in `tests/it`.
        for text in ["Handshake failed", "Multistream select failed"] {
            for attempts in [
                vec![failed_attempt(text)],
                vec![failed_attempt(text), refused_attempt(1)],
                vec![failed_attempt("reset"), failed_attempt(text)],
            ] {
                assert_eq!(
                    kind(&dial_failure(DialError::Transport(attempts))),
                    Some(UnnamedDialFailure::Handshake),
                    "{text}"
                );
            }
        }
    }
}
