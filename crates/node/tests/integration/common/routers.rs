// SPDX-License-Identifier: AGPL-3.0-only
//! A network of nodes behind routers, in memory. A direct dial reaches a node only as the
//! router in front of it lets it: a router at home takes nothing that nobody behind it
//! asked for, so two such nodes meet only when both dial each other. A dial through the
//! relay always arrives. No packet leaves the process, so the addresses can be public ones,
//! which the dial filter of the node takes.

use std::{
    collections::HashMap,
    future::{Ready, poll_fn, ready},
    io,
    pin::Pin,
    sync::{Arc, Mutex, MutexGuard},
    task::{Context, Poll},
    time::Duration,
};

use libp2p::{
    Multiaddr, PeerId, Transport, TransportError,
    core::{
        muxing::SubstreamBox,
        transport::{DialOpts, ListenerId, MemoryTransport, TransportEvent},
    },
    futures::{FutureExt as _, future::BoxFuture, join},
    multiaddr::Protocol,
};
use tokio::sync::{mpsc, oneshot};

/// How long a dial waits that nobody answers.
const UNANSWERED: Duration = Duration::from_secs(1);

/// What stands between a node and the others.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Router {
    /// It passes every connection on.
    Open,
    /// It lets in only an address that the node dials at that moment.
    AtHome,
    /// As at home, and it shows a new port to every target, so nobody finds the node.
    MovesThePort,
}

/// A connection that reached a node, before any handshake.
pub struct Arrived {
    pub stream: SubstreamBox,
    /// The address of the node at which it arrived.
    pub local: Multiaddr,
    /// Where it comes from.
    pub from: Multiaddr,
}

/// One direct dial, whatever became of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dialed {
    pub from: Multiaddr,
    pub to: Multiaddr,
}

struct Door {
    router: Router,
    peer: PeerId,
    arriving: mpsc::UnboundedSender<Arrived>,
}

struct Waiting {
    dial: Dialed,
    answer: oneshot::Sender<SubstreamBox>,
}

#[derive(Default)]
struct State {
    doors: HashMap<Multiaddr, Door>,
    dials: Vec<Dialed>,
    waiting: Vec<Waiting>,
}

/// The network. A clone is the same one.
#[derive(Clone, Default)]
pub struct Network(Arc<Mutex<State>>);

/// The address of the relay, up to its circuit part.
fn relay() -> Multiaddr {
    let relay = libp2p::identity::Keypair::ed25519_from_bytes([7; 32]).unwrap();
    "/ip4/192.0.3.1/tcp/4001"
        .parse::<Multiaddr>()
        .unwrap()
        .with(Protocol::P2p(relay.public().to_peer_id()))
        .with(Protocol::P2pCircuit)
}

/// The address of `peer` through the relay.
pub fn behind_the_relay(peer: PeerId) -> Multiaddr {
    relay().with(Protocol::P2p(peer))
}

fn is_circuit(address: &Multiaddr) -> bool {
    address.iter().any(|part| part == Protocol::P2pCircuit)
}

fn without_peer(address: &Multiaddr) -> Multiaddr {
    address
        .iter()
        .filter(|part| !matches!(part, Protocol::P2p(_)))
        .collect()
}

/// The two ends of a new connection in memory.
async fn wire() -> (SubstreamBox, SubstreamBox) {
    let mut listening = MemoryTransport::new();
    listening
        .listen_on(ListenerId::next(), "/memory/0".parse().unwrap())
        .unwrap();
    let event = poll_fn(|cx| Pin::new(&mut listening).poll(cx)).await;
    let address = event.into_new_address().unwrap();
    let options = DialOpts {
        role: libp2p::core::Endpoint::Dialer,
        port_use: libp2p::core::transport::PortUse::New,
    };
    let dial = MemoryTransport::new().dial(address, options).unwrap();
    let (dialed, arrived) = join!(dial, poll_fn(|cx| Pin::new(&mut listening).poll(cx)));
    let (upgrade, _) = arrived.into_incoming().unwrap();
    (
        SubstreamBox::new(dialed.unwrap()),
        SubstreamBox::new(upgrade.await.unwrap()),
    )
}

impl Network {
    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap()
    }

    /// `peer` is reached at `address` through `router`; its connections arrive at the
    /// receiver.
    pub fn joins(
        &self,
        peer: PeerId,
        address: &Multiaddr,
        router: Router,
    ) -> mpsc::UnboundedReceiver<Arrived> {
        let (arriving, arrives) = mpsc::unbounded_channel();
        let door = Door {
            router,
            peer,
            arriving,
        };
        self.state().doors.insert(without_peer(address), door);
        arrives
    }

    /// The addresses that `from` dialed directly so far, in order.
    pub fn dialed_by(&self, from: &Multiaddr) -> Vec<Multiaddr> {
        let state = self.state();
        let own = state.dials.iter().filter(|dial| dial.from == *from);
        own.map(|dial| dial.to.clone()).collect()
    }

    /// A connection of `caller` to `target` through the relay.
    pub async fn circuit(&self, caller: PeerId, target: PeerId) -> io::Result<SubstreamBox> {
        let (near, far) = wire().await;
        let state = self.state();
        let door = state.doors.values().find(|door| door.peer == target);
        let arrived = Arrived {
            stream: far,
            local: relay(),
            from: Multiaddr::empty().with(Protocol::P2p(caller)),
        };
        door.and_then(|door| door.arriving.send(arrived).ok())
            .map(|()| near)
            .ok_or_else(|| io::Error::from(io::ErrorKind::ConnectionRefused))
    }

    /// A direct dial from `from` to `to`.
    pub async fn dial(&self, from: &Multiaddr, to: &Multiaddr) -> io::Result<SubstreamBox> {
        let dial = Dialed {
            from: from.clone(),
            to: without_peer(to),
        };
        let (near, far) = wire().await;
        let waits = {
            let mut state = self.state();
            state.dials.push(dial.clone());
            match state.reach(&dial, far) {
                Ok(()) => return Ok(near),
                Err(waits) => waits,
            }
        };
        match tokio::time::timeout(UNANSWERED, waits).await {
            Ok(Ok(stream)) => Ok(stream),
            Ok(Err(_)) | Err(_) => Err(io::Error::from(io::ErrorKind::TimedOut)),
        }
    }
}

impl State {
    fn keeps_the_port(&self, address: &Multiaddr) -> bool {
        self.doors
            .get(address)
            .is_some_and(|door| door.router != Router::MovesThePort)
    }

    /// Brings `stream` to the other end of `dial`, or waits until that end dials back.
    fn reach(
        &mut self,
        dial: &Dialed,
        stream: SubstreamBox,
    ) -> Result<(), oneshot::Receiver<SubstreamBox>> {
        if let Some(door) = self.doors.get(&dial.to)
            && door.router == Router::Open
        {
            let _ = door.arriving.send(Arrived {
                stream,
                local: dial.to.clone(),
                from: dial.from.clone(),
            });
            return Ok(());
        }
        let meets = |held: &Waiting| {
            held.dial.from == dial.to && held.dial.to == dial.from && !held.answer.is_closed()
        };
        let (keeps, other) = (
            self.keeps_the_port(&dial.from) && self.keeps_the_port(&dial.to),
            self.waiting.iter().position(meets),
        );
        if keeps && let Some(other) = other {
            let _ = self.waiting.swap_remove(other).answer.send(stream);
            return Ok(());
        }
        let (answer, waits) = oneshot::channel();
        self.waiting.push(Waiting {
            dial: dial.clone(),
            answer,
        });
        Err(waits)
    }
}

/// The transport of the node `peer`, which others see at `address`.
pub struct Wires {
    pub network: Network,
    pub peer: PeerId,
    pub address: Multiaddr,
    pub arrives: mpsc::UnboundedReceiver<Arrived>,
    /// The listener of the node and the address to tell for it, until it was told.
    pub listens: Option<(ListenerId, Option<Multiaddr>)>,
}

impl Transport for Wires {
    type Output = SubstreamBox;
    type Error = io::Error;
    type ListenerUpgrade = Ready<io::Result<SubstreamBox>>;
    type Dial = BoxFuture<'static, io::Result<SubstreamBox>>;

    fn listen_on(
        &mut self,
        id: ListenerId,
        address: Multiaddr,
    ) -> Result<(), TransportError<io::Error>> {
        self.listens = Some((id, Some(address)));
        Ok(())
    }

    fn remove_listener(&mut self, _: ListenerId) -> bool {
        false
    }

    fn dial(
        &mut self,
        address: Multiaddr,
        _: DialOpts,
    ) -> Result<Self::Dial, TransportError<io::Error>> {
        let (network, peer, from) = (self.network.clone(), self.peer, self.address.clone());
        Ok(async move {
            match address.iter().last() {
                Some(Protocol::P2p(target)) if is_circuit(&address) => {
                    network.circuit(peer, target).await
                }
                _ => network.dial(&from, &address).await,
            }
        }
        .boxed())
    }

    fn poll(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<TransportEvent<Self::ListenerUpgrade, io::Error>> {
        let this = self.get_mut();
        let Some((listener_id, untold)) = &mut this.listens else {
            return Poll::Pending;
        };
        let listener_id = *listener_id;
        if let Some(listen_addr) = untold.take() {
            return Poll::Ready(TransportEvent::NewAddress {
                listener_id,
                listen_addr,
            });
        }
        this.arrives.poll_recv(cx).map(|arrived| {
            let arrived = arrived.expect("the network holds the other end");
            TransportEvent::Incoming {
                listener_id,
                upgrade: ready(Ok(arrived.stream)),
                local_addr: arrived.local,
                send_back_addr: arrived.from,
            }
        })
    }
}
