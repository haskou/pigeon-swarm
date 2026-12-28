// SPDX-License-Identifier: AGPL-3.0-only
//! The streams that this node opens on a connection through a relay: those of Identify, and
//! no other one, whichever behaviour asks and whether it asks before or after the proof.

use libp2p::core::upgrade::DeniedUpgrade;

use super::*;

const PUSH: &str = "/ipfs/id/push/1.0.0";

/// Every protocol that a node could open on a direct connection, and one that no node knows.
const NEVER_OPENED: [&str; 8] = [
    MAILBOX,
    "/pigeon/directory/0",
    "/pigeon/mailbox-notify/1",
    "/pigeon/intro-notify/1",
    "/pigeon/block/1",
    "/libp2p/circuit/relay/0.2.0/hop",
    "/libp2p/circuit/relay/0.2.0/stop",
    "/pigeon/not-a-protocol/1",
];

/// An inner handler that asks for a stream of each protocol in `wanted`.
#[derive(Default)]
struct Asker {
    wanted: Vec<&'static str>,
    refused: Vec<&'static str>,
}

impl ConnectionHandler for Asker {
    type FromBehaviour = Infallible;
    type ToBehaviour = Infallible;
    type InboundProtocol = DeniedUpgrade;
    type OutboundProtocol = ReadyUpgrade<StreamProtocol>;
    type InboundOpenInfo = ();
    type OutboundOpenInfo = &'static str;

    fn listen_protocol(&self) -> SubstreamProtocol<DeniedUpgrade, ()> {
        SubstreamProtocol::new(DeniedUpgrade, ())
    }

    fn poll(
        &mut self,
        _: &mut Context<'_>,
    ) -> Poll<ConnectionHandlerEvent<ReadyUpgrade<StreamProtocol>, &'static str, Infallible>> {
        match self.wanted.pop() {
            Some(protocol) => Poll::Ready(ConnectionHandlerEvent::OutboundSubstreamRequest {
                protocol: SubstreamProtocol::new(
                    ReadyUpgrade::new(StreamProtocol::new(protocol)),
                    protocol,
                ),
            }),
            None => Poll::Pending,
        }
    }

    fn on_behaviour_event(&mut self, event: Infallible) {
        match event {}
    }

    fn on_connection_event(
        &mut self,
        event: ConnectionEvent<DeniedUpgrade, ReadyUpgrade<StreamProtocol>, (), &'static str>,
    ) {
        if let ConnectionEvent::DialUpgradeError(DialUpgradeError { info, .. }) = event {
            self.refused.push(info);
        }
    }
}

/// The protocols whose streams `handler` opens until it has nothing more to do, sorted.
fn opened(handler: &mut ProofHandler<Asker>) -> Vec<&'static str> {
    let mut opened = Vec::new();
    let mut cx = Context::from_waker(noop_waker_ref());
    while let Poll::Ready(event) = handler.poll(&mut cx) {
        if let ConnectionHandlerEvent::OutboundSubstreamRequest { protocol } = event
            && let OpenInfo::Inner(protocol) = protocol.info()
        {
            opened.push(*protocol);
        }
    }
    opened.sort_unstable();
    opened
}

fn everything() -> Vec<&'static str> {
    [&NEVER_OPENED[..], &[IDENTIFY, PUSH]].concat()
}

fn asking(path: ConnectionPath) -> ProofHandler<Asker> {
    let inner = Asker {
        wanted: everything(),
        ..Asker::default()
    };
    let state = ClassState::new(false, ProofRole::Opens, path);
    ProofHandler::new(inner, state, remote(), Duration::from_secs(5))
}

#[tokio::test]
async fn a_proven_relayed_connection_opens_the_streams_of_identify_and_refuses_every_other() {
    let mut handler = asking(ConnectionPath::Relayed);
    assert_eq!(opened(&mut handler), [""; 0], "before the proof");

    // What was asked before the proof verified, then the same after it.
    handler.on_outcome(Outcome::Verified);
    for moment in ["held", "asked later"] {
        assert_eq!(opened(&mut handler), [IDENTIFY, PUSH], "{moment}");
        let mut refused = std::mem::take(&mut handler.inner.refused);
        refused.sort_unstable();
        let mut never = NEVER_OPENED.to_vec();
        never.sort_unstable();
        assert_eq!(refused, never, "{moment}: each behaviour is told");
        handler.inner.wanted = everything();
    }
}

#[tokio::test]
async fn a_proven_direct_connection_opens_every_stream() {
    let mut handler = asking(ConnectionPath::Direct);
    let _pending = opened(&mut handler);

    handler.on_outcome(Outcome::Verified);

    assert_eq!(opened(&mut handler).len(), everything().len());
    assert_eq!(handler.inner.refused, [""; 0]);
}
