// SPDX-License-Identifier: AGPL-3.0-only
//! The handler of hole punching on one connection. On a relayed one it holds the handler of
//! the library still until the punch may start, and counts the exchanges that the peer
//! opens. On a direct one it does nothing: the class of the connection refuses the protocol.

use std::task::{Context, Poll};

use libp2p::{
    dcutr,
    swarm::{
        ConnectionHandler, ConnectionHandlerEvent, SubstreamProtocol, THandler, THandlerInEvent,
        THandlerOutEvent, handler::ConnectionEvent,
    },
};

use super::circuits::MOST_TRIES;
use crate::connection_gate::ConnectionPath;

type Library = THandler<dcutr::Behaviour>;

/// What the behaviour tells the handler.
#[derive(Debug)]
pub enum Command {
    /// The peer proved itself and the punch may start.
    Start,
    /// A command of the library.
    Library(THandlerInEvent<dcutr::Behaviour>),
}

/// What the handler tells the behaviour.
#[derive(Debug)]
pub enum Report {
    /// The peer opened more exchanges than a punch has.
    TooManyTries,
    /// An event of the library.
    Library(THandlerOutEvent<dcutr::Behaviour>),
}

/// The handler of one connection.
pub struct PunchHandler {
    library: Library,
    path: ConnectionPath,
    has_started: bool,
    /// The exchanges that the peer opened. The library counts them in one byte and has no
    /// limit, so it never sees one too many.
    taken: u8,
    /// One too many was opened, and the behaviour does not know yet.
    has_too_many: bool,
}

impl PunchHandler {
    /// The handler of a new connection with this `path` around the one of the library.
    pub(super) const fn new(library: Library, path: ConnectionPath) -> Self {
        Self {
            library,
            path,
            has_started: false,
            taken: 0,
            has_too_many: false,
        }
    }
}

impl ConnectionHandler for PunchHandler {
    type FromBehaviour = Command;
    type ToBehaviour = Report;
    type InboundProtocol = <Library as ConnectionHandler>::InboundProtocol;
    type OutboundProtocol = <Library as ConnectionHandler>::OutboundProtocol;
    type InboundOpenInfo = <Library as ConnectionHandler>::InboundOpenInfo;
    type OutboundOpenInfo = <Library as ConnectionHandler>::OutboundOpenInfo;

    fn listen_protocol(&self) -> SubstreamProtocol<Self::InboundProtocol, Self::InboundOpenInfo> {
        self.library.listen_protocol()
    }

    /// A relayed connection lives until its punch has a result; its life is limited where its
    /// bytes are.
    fn connection_keep_alive(&self) -> bool {
        self.path == ConnectionPath::Relayed
    }

    fn poll(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<
        ConnectionHandlerEvent<Self::OutboundProtocol, Self::OutboundOpenInfo, Self::ToBehaviour>,
    > {
        if std::mem::take(&mut self.has_too_many) {
            return Poll::Ready(ConnectionHandlerEvent::NotifyBehaviour(
                Report::TooManyTries,
            ));
        }
        if !self.has_started {
            return Poll::Pending;
        }
        self.library
            .poll(cx)
            .map(|event| event.map_custom(Report::Library))
    }

    fn on_behaviour_event(&mut self, command: Self::FromBehaviour) {
        match command {
            Command::Start => self.has_started = true,
            Command::Library(command) => self.library.on_behaviour_event(command),
        }
    }

    fn on_connection_event(
        &mut self,
        event: ConnectionEvent<
            Self::InboundProtocol,
            Self::OutboundProtocol,
            Self::InboundOpenInfo,
            Self::OutboundOpenInfo,
        >,
    ) {
        if matches!(event, ConnectionEvent::FullyNegotiatedInbound(_)) {
            if self.taken == MOST_TRIES {
                self.has_too_many = true;
                return;
            }
            self.taken += 1;
        }
        self.library.on_connection_event(event);
    }
}

#[cfg(test)]
mod tests;
