// SPDX-License-Identifier: AGPL-3.0-only
//! The learning connection of a node typed as a name and a port (networks design, "Node address
//! and authentication"): the client dials the endpoint with no peer id, and the id it reports is
//! the one that the Noise handshake of the connection authenticated; no id is read from a
//! message, a record or a name. The connection is closed as soon as the id is known, so nothing
//! is requested and nothing is stored here. One time limit bounds the name lookup and the
//! handshake together.

use std::collections::VecDeque;

use libp2p::{
    Multiaddr,
    futures::StreamExt as _,
    swarm::{DialError, SwarmEvent},
};
use pigeon_crypto::clock::timeout;
use pigeon_net::mailbox_v1::MailboxV1ClientCodec;
use pigeon_platform::timer::TokioTimer;
use pigeon_sdk::{
    error::TransportError,
    node_address::{ConnectFailure, NodeEndpoint},
    port::{NodeProbe, ProbedNode},
    protocol_floor::WireProtocol,
};

use crate::{
    offer::mailbox_offer,
    resolve::{self, Admission},
    transport::{OPERATION_TIMEOUT, build_swarm},
};

/// The learning connection as a probe. It holds no rule: the one address is the endpoint that the
/// person typed, so it is dialled as typed and no setting applies.
#[derive(Debug, Clone, Copy, Default)]
#[non_exhaustive]
pub struct Libp2pNodeProbe;

impl NodeProbe for Libp2pNodeProbe {
    async fn authenticated_node(
        &self,
        endpoint: &NodeEndpoint,
    ) -> Result<ProbedNode, TransportError> {
        timeout(&TokioTimer, OPERATION_TIMEOUT, learn(endpoint))
            .await
            .map_err(|_| TransportError::TimedOut)?
    }
}

/// How many dials of one learning connection are in flight at once: the default dial
/// concurrency factor of libp2p-swarm 0.48, which libp2p applies to the addresses of a peer
/// whose id is known. A name that answers with thousands of addresses cannot make the client open
/// that many sockets (the answer of a lookup is input from the network).
const MAX_DIALS_IN_FLIGHT: usize = 8;

/// The addresses of one learning connection that still wait for a dial, and the dials in flight.
/// The pure half of [`learn`]: it holds the rule that no more than [`MAX_DIALS_IN_FLIGHT`] dials
/// are open, whatever the number of addresses.
struct Dials {
    waiting: VecDeque<Multiaddr>,
    in_flight: usize,
}

impl Dials {
    fn new(addresses: Vec<Multiaddr>) -> Self {
        Self {
            waiting: addresses.into(),
            in_flight: 0,
        }
    }

    /// The next address to dial, which counts as in flight from now on; `None` while the window
    /// is full or no address waits.
    fn start_next(&mut self) -> Option<Multiaddr> {
        if self.in_flight >= MAX_DIALS_IN_FLIGHT {
            return None;
        }
        let next = self.waiting.pop_front()?;
        self.in_flight += 1;
        Some(next)
    }

    /// One dial in flight ended without a connection.
    const fn failed(&mut self) {
        self.in_flight = self.in_flight.saturating_sub(1);
    }

    /// No dial is in flight and none waits: every address failed.
    fn is_exhausted(&self) -> bool {
        self.in_flight == 0 && self.waiting.is_empty()
    }
}

/// The failures of the dials of one learning connection, each classified when it arrives: whether
/// a dial was refused, and the last failure that is no refusal. It keeps no list, so a name that
/// answers with thousands of addresses costs no more than one that answers with one.
struct Failures {
    refused: Option<TransportError>,
    other: Option<TransportError>,
}

impl Failures {
    const fn new() -> Self {
        Self {
            refused: None,
            other: None,
        }
    }

    fn record(&mut self, error: DialError) {
        let failure = resolve::dial_failure(error);
        if ConnectFailure::of(&failure) == Some(ConnectFailure::ConnectionRefused) {
            self.refused = Some(failure);
        } else {
            self.other = Some(failure);
        }
    }

    /// Why no address connected: the last failure that is no refusal, else
    /// [`ConnectFailure::ConnectionRefused`], because every dial was refused, and an invalid
    /// address when nothing was dialled.
    fn into_error(self) -> TransportError {
        self.other
            .or(self.refused)
            .unwrap_or(TransportError::InvalidAddress)
    }
}

/// Dials the addresses of `endpoint`, which the person typed ([`Admission::Typed`]; its only
/// caller is `reach_node`, on the node that a command names), at most [`MAX_DIALS_IN_FLIGHT`]
/// at once, and returns the peer id of the first connection that the handshake authenticates,
/// with the address that was connected (an IP address that the name resolved to, never a name).
async fn learn(endpoint: &NodeEndpoint) -> Result<ProbedNode, TransportError> {
    let offer = mailbox_offer(WireProtocol::Mailbox.newest()).map_err(TransportError::connect)?;
    let mut swarm = build_swarm::<MailboxV1ClientCodec>(&offer)?;
    let mut dials =
        Dials::new(resolve::destinations(&endpoint.multiaddr(), Admission::Typed).await?);
    let mut failures = Failures::new();
    loop {
        while let Some(destination) = dials.start_next() {
            if let Err(error) = swarm.dial(destination) {
                dials.failed();
                failures.record(error);
            }
        }
        if dials.is_exhausted() {
            return Err(failures.into_error());
        }
        match swarm.select_next_some().await {
            SwarmEvent::ConnectionEstablished {
                peer_id,
                endpoint: connected,
                ..
            } => {
                return Ok(ProbedNode::new(
                    peer_id,
                    connected.get_remote_address().clone(),
                ));
            }
            SwarmEvent::OutgoingConnectionError { error, .. } => {
                dials.failed();
                failures.record(error);
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resolve::UnnamedDialFailure;

    fn addresses(count: usize) -> Vec<Multiaddr> {
        (1..=count)
            .map(|index| format!("/ip4/192.0.2.{index}/tcp/4001").parse().unwrap())
            .collect()
    }

    #[test]
    fn a_name_with_many_addresses_never_has_more_than_the_window_of_dials_open() {
        let mut dials = Dials::new(addresses(200));
        let mut started = Vec::new();
        while let Some(address) = dials.start_next() {
            started.push(address);
        }
        assert_eq!(started.len(), MAX_DIALS_IN_FLIGHT);
        // Every failure opens room for exactly one more dial, never for two.
        for round in 0..192 {
            dials.failed();
            assert!(dials.start_next().is_some(), "round {round}");
            assert!(dials.start_next().is_none(), "round {round}");
            assert!(dials.in_flight <= MAX_DIALS_IN_FLIGHT);
        }
    }

    #[test]
    fn every_address_is_dialled_once_in_the_order_of_the_lookup() {
        let all = addresses(20);
        let mut dials = Dials::new(all.clone());
        let mut started = Vec::new();
        // Each address is started once and fails once, so the rounds are bounded: a broken
        // window fails the assertions below instead of looping.
        for _ in 0..all.len() {
            while let Some(address) = dials.start_next() {
                started.push(address);
            }
            if dials.is_exhausted() {
                break;
            }
            dials.failed();
        }
        assert!(dials.is_exhausted());
        assert_eq!(started, all);
    }

    #[test]
    fn the_window_is_full_at_the_limit_and_failure_frees_one_slot() {
        let mut dials = Dials::new(addresses(MAX_DIALS_IN_FLIGHT + 1));
        for _ in 0..MAX_DIALS_IN_FLIGHT {
            assert!(dials.start_next().is_some());
        }
        assert!(dials.start_next().is_none(), "the window is full");
        dials.failed();
        assert!(dials.start_next().is_some(), "a failure freed one slot");
        assert!(dials.start_next().is_none());
    }

    #[test]
    fn the_dials_are_exhausted_only_when_none_waits_and_none_is_open() {
        let mut dials = Dials::new(addresses(1));
        assert!(!dials.is_exhausted(), "one address waits");
        assert!(dials.start_next().is_some());
        assert!(!dials.is_exhausted(), "one dial is open");
        dials.failed();
        assert!(dials.is_exhausted());
        assert!(dials.start_next().is_none());
    }

    #[test]
    fn a_failure_with_no_dial_open_does_not_wrap_the_count() {
        let mut dials = Dials::new(addresses(0));
        dials.failed();
        assert_eq!(dials.in_flight, 0);
    }

    fn refused() -> DialError {
        DialError::Transport(vec![(
            "/ip4/127.0.0.1/tcp/1".parse().unwrap(),
            libp2p::TransportError::Other(std::io::Error::from(
                std::io::ErrorKind::ConnectionRefused,
            )),
        )])
    }

    #[test]
    fn no_dial_failure_at_all_is_an_invalid_address() {
        assert_eq!(Failures::new().into_error(), TransportError::InvalidAddress);
    }

    #[test]
    fn every_dial_refused_is_a_refused_connection() {
        let mut failures = Failures::new();
        failures.record(refused());
        failures.record(refused());
        assert_eq!(
            ConnectFailure::of(&failures.into_error()),
            Some(ConnectFailure::ConnectionRefused)
        );
    }

    #[test]
    fn one_dial_that_failed_another_way_gives_its_kind_whatever_its_place_among_refusals() {
        for order in [
            [refused(), DialError::Aborted],
            [DialError::Aborted, refused()],
        ] {
            let mut failures = Failures::new();
            for error in order {
                failures.record(error);
            }
            let TransportError::Connect(cause) = failures.into_error() else {
                panic!("a failed dial is a connect failure");
            };
            assert_eq!(
                cause.inner().downcast_ref(),
                Some(&UnnamedDialFailure::NotCarriedOut),
                "{cause:?}"
            );
        }
    }
}
