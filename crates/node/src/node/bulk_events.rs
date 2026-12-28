// SPDX-License-Identifier: AGPL-3.0-only
//! What the swarm loop does with the events of the bulk streams: each goes to what its protocol
//! belongs to.

use pigeon_net::{blocks::protocol as blocks_protocol, bulk::BulkEvent};

use super::Node;

impl Node {
    /// An event of the bulk streams.
    pub(super) fn on_bulk_event(&mut self, event: BulkEvent) {
        match event {
            BulkEvent::Inbound(stream) if *stream.protocol() == blocks_protocol() => {
                let class = self.class_of(stream.connection_id());
                self.objects.serve(stream, class);
            }
            event => {
                if let Some(event) = self.pulls.take(event) {
                    self.on_forwarding_event(event);
                }
            }
        }
    }
}
