// SPDX-License-Identifier: AGPL-3.0-only
//! What the swarm loop does for the bootstrap: the dials it orders each tick, and the events of
//! the gate and of the gated behaviours, which tell it when a peer is authenticated (the
//! bootstrap counts them and reports a change to the owner of the node). Hole punching hears
//! of the same two events.

use libp2p::identify;
use tokio::sync::mpsc;

use super::{BehaviourEvent, Node, NodeEvent};
use crate::node_proof::GateEvent;

impl Node {
    /// The dials of the bootstrap rounds of this tick (cache, then invitation)
    /// and of its test dials. `--peer` dials are not among them.
    pub(super) fn dial_bootstrap(&mut self) {
        for dial in self.bootstrap.tick() {
            let connection = dial.connection();
            if let Err(err) = self.swarm.dial(dial.into_options()) {
                tracing::debug!(%err, "bootstrap dial not started");
                self.bootstrap.dial_not_started(connection);
            }
        }
    }

    /// Tells the owner how many peers are authenticated, when that changed.
    pub(super) fn report_authenticated(
        changed: Option<u32>,
        events: &mpsc::UnboundedSender<NodeEvent>,
    ) {
        if let Some(count) = changed {
            let _ = events.send(NodeEvent::AuthenticatedPeers(count));
        }
    }

    /// An event of the gate or of the gated behaviours.
    pub(super) fn on_gated_event(
        &mut self,
        event: GateEvent<BehaviourEvent>,
        events: &mpsc::UnboundedSender<NodeEvent>,
    ) {
        match event {
            GateEvent::NodeVerified { peer, connection } => {
                self.punch_after_proof(peer, connection);
                let changed = self.bootstrap.node_verified(connection);
                Self::report_authenticated(changed, events);
            }
            GateEvent::Inner(BehaviourEvent::MailboxV1(event)) => self.on_mailbox_v1_event(event),
            GateEvent::Inner(BehaviourEvent::Directory(event)) => self.on_directory_event(event),
            GateEvent::Inner(BehaviourEvent::Notify(event)) => self.on_notify_event(event),
            GateEvent::Inner(BehaviourEvent::Bulk(event)) => self.on_bulk_event(event),
            GateEvent::Inner(BehaviourEvent::Identify(identify::Event::Received {
                connection_id,
                peer_id,
                info,
            })) => {
                tracing::debug!(%peer_id, agent = ?info.agent_version, "identified");
                let changed = self.bootstrap.identified(connection_id, peer_id, &info);
                Self::report_authenticated(changed, events);
                self.peer_speaks(connection_id, &info.protocols);
                let punch = &mut self.swarm.behaviour_mut().inner_mut().punch;
                punch.reported(connection_id, &info.observed_addr);
            }
            GateEvent::Inner(BehaviourEvent::Punch(ended)) => self.punch_ended(ended),
            GateEvent::Inner(
                BehaviourEvent::Identify(_)
                | BehaviourEvent::Gate(_)
                | BehaviourEvent::Relay(_)
                | BehaviourEvent::RelayClient(_),
            ) => {}
        }
    }
}
