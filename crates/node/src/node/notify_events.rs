// SPDX-License-Identifier: AGPL-3.0-only
//! The notify streams of `/pigeon/mailbox-notify/1` and
//! `/pigeon/intro-notify/1` as the swarm loop receives them (ADR 0036 rule 3
//! item 3, the first two steps): everything that costs nothing but the stream
//! is decided here, before a byte is written, and a stream that fails a step is
//! dropped at once. The rest runs in the task of the stream (`crate::notify`).

use pigeon_net::notify::{NotifyEvent, NotifyStream};

use super::Node;
use crate::{
    networks::{Route, Scope},
    notify::serve,
};

impl Node {
    /// An event of the notify behaviour. The node opens no notify stream, and a
    /// second stream of a connection was dropped by the behaviour unread.
    pub(super) fn on_notify_event(&mut self, event: NotifyEvent) {
        match event {
            NotifyEvent::Inbound(stream) => self.accept_notify_stream(stream),
            NotifyEvent::SecondStream { .. }
            | NotifyEvent::Opened(_)
            | NotifyEvent::OpenFailed { .. } => {}
        }
    }

    /// Takes the stream into a task when the node serves notices in the network of the
    /// connection, the connection may hold this protocol (rule 1), it has a source prefix
    /// to count it under (rule 5), and its request bucket has a token (rule 3, item 3 (b)).
    /// Otherwise the stream is dropped here, unread and unanswered.
    fn accept_notify_stream(&mut self, stream: NotifyStream) {
        let connection = stream.connection_id();
        let route = match (self.scopes.of(connection), &self.networks) {
            (Scope::Public, _) => self.notify.clone().map(|serving| (serving, None)),
            (Scope::Named(network), Some(networks)) if self.notify.is_some() => networks
                .notify(&network, stream.kind())
                .map(|Route { service, floor }| (service, Some(floor))),
            (Scope::Named(_) | Scope::Closing, _) => None,
        };
        let Some((serving, floor)) = route else {
            return;
        };
        if !self.classes.allows(connection, stream.kind()) {
            return;
        }
        let Some(source) = self.request_policy.source_of(connection) else {
            return;
        };
        let class = self.class_of(connection);
        if !self.request_policy.spend(&stream.peer(), connection, class) {
            return;
        }
        tokio::spawn(serve(serving, stream, source, floor));
    }
}
