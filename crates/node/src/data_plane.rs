// SPDX-License-Identifier: AGPL-3.0-only
//! The data plane of one instance of the node: the objects that it serves, its pulls, and the
//! paths that it carries for others or that end at it.
//!
//! The public node and each private network have one [`DataPlane`], and their swarm loops tell
//! it the same things in the same calls. What differs is said once: by [`PlaneNetwork`] when
//! it is made, by the class of a peer, which only the public network has, and by the peers
//! that the owner lists.

use std::collections::HashSet;

use libp2p::{
    PeerId, Swarm,
    core::ConnectedPoint,
    swarm::{ConnectionId, NetworkBehaviour},
};
use pigeon_net::{
    blocks::protocol as blocks_protocol,
    bulk::{BulkBehaviour, BulkEvent},
    dial_filter::DialPolicy,
    forwarding::PathNetwork,
};
use pigeon_platform::key_files::NodeInstanceName;

use crate::{
    connection_gate::PrefixLengths,
    forwarding::{Forwarder, Forwarding, ForwardingCounts, LinkSource, OwnEnd, Target, WantedHop},
    node_proof::ConnectionClass,
    objects::{LinkWork, ListedPeers, ObjectServing, ObjectStreams, PullLinks, ThroughOthers},
    relay::admission::GivenReservations,
};

/// The network of a data plane, with what only that kind of network has.
pub(crate) enum PlaneNetwork {
    /// The public one. A link is a connection with a reservation: to a target one that this
    /// node gave, and to this node one that it holds, which its loop reports.
    Public {
        /// The reservations that the relay of this node gives.
        given: GivenReservations,
        /// Which relays a pull dials.
        relays: DialPolicy,
    },
    /// A private one. A link is a connection that its target dialed. The node pulls from the
    /// listed peers alone, and through the members that have a connection.
    Private,
}

/// What a data plane is made of.
pub(crate) struct DataPlaneSetup {
    /// This node in the instance.
    pub(crate) own: PeerId,
    /// This node as an end of a path, with the limits of the instance.
    pub(crate) end: OwnEnd,
    /// Whether it carries the paths of others.
    pub(crate) is_forwarding: bool,
    /// What cuts an address to its source.
    pub(crate) prefixes: PrefixLengths,
    /// The streams of a pull that one connection carries at once.
    pub(crate) streams: usize,
    /// The peers that the owner lists.
    pub(crate) listed: HashSet<PeerId>,
    /// The network.
    pub(crate) network: PlaneNetwork,
}

/// What the swarm loop has to do for the data plane.
pub(crate) enum PlaneWork {
    /// Open the hop of a path.
    Hop(WantedHop),
    /// Do what a pull needs.
    Pull(LinkWork),
}

/// The data plane of one instance.
pub(crate) struct DataPlane {
    network: PathNetwork,
    /// What serves the objects, on a node that stores some.
    objects: ObjectStreams,
    /// The connections and the dials of the pulls.
    pulls: PullLinks,
    /// Passes data on between two nodes that cannot reach each other (ADR 0040).
    forwarder: Forwarder,
    /// Serves the nodes that reach this one only through another one.
    target: Target,
}

impl DataPlane {
    /// A data plane without a connection, which serves no object yet.
    pub(crate) fn new(setup: DataPlaneSetup) -> Self {
        let DataPlaneSetup {
            own,
            end,
            is_forwarding,
            prefixes,
            streams,
            listed,
            network,
        } = setup;
        let (network, links, pulls_from, relays) = match network {
            PlaneNetwork::Public { given, relays } => {
                let links = LinkSource::Reservations(given);
                (PathNetwork::Public, links, None, Some(relays))
            }
            PlaneNetwork::Private => {
                let links = LinkSource::Dialed(listed.clone());
                (PathNetwork::Private, links, Some(listed.clone()), None)
            }
        };
        let forwarding = Forwarding {
            is_on: is_forwarding,
            limits: end.limits,
        };
        let forwarder = Forwarder::new(forwarding, own, prefixes, links);
        let through = ThroughOthers::new(own, end.clone(), forwarder.first_hops(), relays);
        Self {
            network,
            objects: ObjectStreams::none(prefixes),
            pulls: PullLinks::new(streams, pulls_from).going(through),
            forwarder,
            target: Target::new(end, listed),
        }
    }

    /// Serves the objects of `network` from now on, with a part of the budget kept for the peers
    /// `listed`, and lets the pulls of `objects` use the connections. Without this the instance
    /// does not offer the block protocol.
    pub(crate) fn serve_objects(
        &mut self,
        objects: &ObjectServing,
        network: NodeInstanceName,
        listed: ListedPeers,
        bulk: &mut BulkBehaviour,
    ) {
        bulk.offer(blocks_protocol());
        let server = objects.server(network.clone(), listed);
        self.objects.serve_from(server);
        objects.pull_through(network, &self.pulls);
    }

    /// The connection `connection` to `peer` is up. In a private network it is ready at once,
    /// and a link of this node when this node dialed it: it dials only the peers that its owner
    /// lists. The public node says both when it knows them.
    pub(crate) fn connected(
        &mut self,
        connection: ConnectionId,
        peer: PeerId,
        endpoint: &ConnectedPoint,
        bulk: &mut BulkBehaviour,
    ) {
        self.objects.connected(connection, endpoint);
        self.pulls.connected(connection, peer, endpoint);
        self.forwarder.connected(connection, peer, endpoint, bulk);
        match self.network {
            PathNetwork::Public => {}
            PathNetwork::Private => {
                self.is_ready(connection);
                if endpoint.is_dialer() && self.target.link_opened(connection) {
                    bulk.keep_open(peer, connection, true);
                }
            }
        }
    }

    /// The other end of `connection` offers its protocols from now on.
    pub(crate) fn is_ready(&mut self, connection: ConnectionId) {
        self.pulls.is_ready(connection);
    }

    /// A relay gave this node a reservation on `connection`, so it may bring paths there.
    pub(crate) fn reservation_began(&self, connection: ConnectionId) {
        self.target.link_opened(connection);
    }

    /// The reservation of this node on `connection` ended.
    pub(crate) fn reservation_ended(&self, connection: ConnectionId) {
        self.target.link_closed(connection);
    }

    /// The connection `connection` is gone.
    pub(crate) fn closed(&mut self, connection: ConnectionId, bulk: &mut BulkBehaviour) {
        self.objects.closed(connection);
        self.pulls.closed(connection);
        self.forwarder.closed(connection, bulk);
        self.target.link_closed(connection);
    }

    /// The dial of `connection` failed.
    pub(crate) fn dial_failed(&mut self, connection: ConnectionId) {
        self.pulls.dial_ended(connection);
    }

    /// The round of hole punching with `peer` ended, or none started.
    pub(crate) fn meeting_ended(&mut self, peer: PeerId) {
        self.pulls.meeting_ended(peer);
    }

    /// Takes one event of the bulk streams to the part that its protocol belongs to: a request
    /// for blocks to the objects, an answer to the pull that asked, a stream on a link to the
    /// target, and any other to the forwarder. `class` gives the class of a connection.
    pub(crate) fn take(
        &mut self,
        event: BulkEvent,
        class: impl Fn(ConnectionId) -> Option<ConnectionClass>,
    ) {
        let event = match event {
            BulkEvent::Inbound(stream) if *stream.protocol() == blocks_protocol() => {
                let class = class(stream.connection_id());
                return self.objects.serve(stream, class);
            }
            event => event,
        };
        let Some(event) = self.pulls.take(event) else {
            return;
        };
        let server = self.objects.of_a_path();
        if let Some(event) = self.target.take(event, &self.forwarder, &class, server) {
            self.forwarder.on_bulk_event(event, class);
        }
    }

    /// Waits until a path or a pull needs something. Nothing is lost when this is dropped.
    pub(crate) async fn next_work(&mut self) -> PlaneWork {
        tokio::select! {
            // This end holds a sender, so the channel never closes.
            Some(hop) = self.forwarder.next_hop() => PlaneWork::Hop(hop),
            work = self.pulls.next_work() => PlaneWork::Pull(work),
        }
    }

    /// Does `work` on the swarm of this instance. `class` gives the class of a connection, and
    /// `bulk` the bulk streams of the swarm.
    pub(crate) fn perform<B: NetworkBehaviour>(
        &mut self,
        work: PlaneWork,
        swarm: &mut Swarm<B>,
        class: impl FnOnce(&B, ConnectionId) -> Option<ConnectionClass>,
        bulk: impl FnOnce(&mut B) -> &mut BulkBehaviour,
    ) {
        match work {
            PlaneWork::Hop(hop) => {
                let class = class(swarm.behaviour(), hop.connection());
                self.forwarder.open(hop, class, bulk(swarm.behaviour_mut()));
            }
            PlaneWork::Pull(work) => self.pulls.perform(work, swarm, bulk),
        }
    }

    /// What this instance passed on for others, since it started.
    pub(crate) fn forwarding_counts(&self) -> ForwardingCounts {
        self.forwarder.counts()
    }

    /// Writes the summary line of the objects for the last interval.
    pub(crate) fn flush_summary(&self) {
        self.objects.flush_summary();
    }
}

#[cfg(test)]
impl DataPlane {
    pub(crate) const fn objects(&mut self) -> &mut ObjectStreams {
        &mut self.objects
    }

    pub(crate) const fn pulls(&mut self) -> &mut PullLinks {
        &mut self.pulls
    }

    pub(crate) const fn forwarder(&self) -> &Forwarder {
        &self.forwarder
    }

    pub(crate) const fn target(&self) -> &Target {
        &self.target
    }
}
