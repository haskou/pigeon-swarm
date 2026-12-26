// SPDX-License-Identifier: AGPL-3.0-only
//! One authenticated `libp2p` connection to one node, for any request-response
//! protocol of the node: the mailbox protocol ([`crate::libp2p_node`]) and the
//! directory protocol ([`crate::directory_node`]) share it. The versions it
//! proposes, and the floor under which it proposes none, are those of a
//! [`ProtocolOffer`]. It also opens the one notify stream of the connection
//! (ADR 0036 section 2.3).
//!
//! Each [`Connection`] owns one swarm with a fresh in-memory identity and one
//! connection to one node. A request that finds the connection closed (the node
//! closes one that opens no stream in time, and networks drop idle ones) is
//! made on a new connection of a new swarm with a new identity, never on the
//! old swarm (ADR 0018 section 3.1). The node peer id that goes into a signed proof is
//! the one the handshake authenticated: the address must end in
//! `/p2p/<peer-id>`, libp2p refuses a node that proves another id, and no peer
//! id is ever taken from a message. A node written as a name (`/dns/<name>/...`)
//! is looked up at every connection, and the addresses it resolved to are checked
//! before they are dialled (`resolve`).
//!
//! Before the first request the connection enters its network (module `entry`). A connection that proved
//! the account is not dialled again when it is lost: the proof needs the device key, which nothing
//! here keeps, so the holder opens another one (`Connection::is_spent`).
//!
//! One driver task polls the swarm for the life of the connection, so a held
//! notify stream never stalls on an idle swarm. The [`Connection`] is the
//! handle: its requests and its stream openings go to the driver over a
//! channel, and it ends when the handle is dropped.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex, PoisonError},
    task::{Context, Waker},
    time::Duration,
};

use libp2p::{
    Multiaddr, PeerId, StreamProtocol, Swarm, SwarmBuilder,
    futures::StreamExt as _,
    multiaddr::Protocol,
    request_response::{self, OutboundRequestId, ProtocolSupport},
    swarm::{ConnectionId, NetworkBehaviour, SwarmEvent, dial_opts::DialOpts},
    tcp, tls,
};

use pigeon_crypto::clock::{Timer as _, TimerSleep, timeout};
use pigeon_net::{
    directory::codec::DirectoryClientCodec,
    notify::{NotifyBehaviour, NotifyEvent, NotifyRole, NotifyStream, OpenFailure},
    transport::TransportWindows,
};
use pigeon_platform::timer::TokioTimer;
use pigeon_proto::mailbox_v1::notify::NotifyKind;
use tokio::{
    select,
    sync::{mpsc, oneshot},
};

use pigeon_sdk::{
    error::TransportError,
    port::{AccessList, AccessSigner},
};

use crate::{
    offer::{NotifyFloors, ProtocolOffer},
    resolve::{self, Admission},
};

pub use self::entry::Access;
use self::entry::EntryRequests;

mod entry;

/// How long one connection attempt or one request may take. A mailbox request
/// can carry a 256 KiB blob.
pub(crate) const OPERATION_TIMEOUT: Duration = Duration::from_secs(30);

/// How long an idle connection is kept; a receiver polls well inside this, and
/// a held notify stream keeps its connection from being idle (ADR 0036 rule 4).
const IDLE_CONNECTION_TIMEOUT: Duration = Duration::from_secs(60);

/// The commands that wait for the driver, for example while it dials again: a held read and one
/// other request. A stream opening behind both waits in its call.
const COMMAND_QUEUE: usize = 2;

/// A request-response codec this connection can carry.
pub trait ClientCodec:
    request_response::Codec<Protocol = StreamProtocol> + Default + Clone + Send + 'static
where
    <Self as request_response::Codec>::Request: Send,
    <Self as request_response::Codec>::Response: Send,
{
}

impl<T> ClientCodec for T
where
    T: request_response::Codec<Protocol = StreamProtocol> + Default + Clone + Send + 'static,
    T::Request: Send,
    T::Response: Send,
{
}

/// The peer id at the end of `/p2p/<peer-id>`.
fn peer_of(address: &Multiaddr) -> Option<PeerId> {
    match address.iter().last() {
        Some(Protocol::P2p(peer)) => Some(peer),
        _ => None,
    }
}

/// `address` without its `/p2p/<peer-id>` suffix: the dial adds the peer id it expects.
pub(crate) fn without_peer(address: &Multiaddr) -> Multiaddr {
    let mut bare = address.clone();
    if matches!(bare.iter().last(), Some(Protocol::P2p(_))) {
        bare.pop();
    }
    bare
}

/// The behaviours of a client swarm: the request-response protocol of the
/// connection, the notify streams, which this end only opens, and the requests that enter a
/// private network.
#[derive(NetworkBehaviour)]
pub(crate) struct Behaviour<C: ClientCodec> {
    requests: request_response::Behaviour<C>,
    notify: NotifyBehaviour,
    entry: EntryRequests,
}

/// A sleep of `time` whose time runs from now on, not from its first wait: a sleep of the timer
/// port begins when it is polled.
pub(crate) fn limit_from_now(time: Duration) -> TimerSleep {
    let mut sleep = TokioTimer.sleep(time);
    // Nothing waits yet: the first wait replaces this waker.
    let _ = sleep.as_mut().poll(&mut Context::from_waker(Waker::noop()));
    sleep
}

/// The identity this client presents on a connection, and whether that connection is up.
#[derive(Clone, Copy)]
pub(crate) struct Presented {
    pub(crate) peer: PeerId,
    pub(crate) up: bool,
}

/// The response of the node to one request.
pub(crate) struct Answered<R> {
    pub(crate) response: R,
    /// The identity of this client on the connection that carried the request: what the node gives
    /// to one identity is of no use to another.
    pub(crate) to: PeerId,
}

/// Where the driver leaves the end of a request.
pub(crate) type Reply<R> = oneshot::Sender<Result<Answered<R>, TransportError>>;

/// A request that was sent. It needs nobody who waits: the driver leaves the end of it here.
pub(crate) struct Sent<R> {
    end: oneshot::Receiver<Result<Answered<R>, TransportError>>,
    /// [`OPERATION_TIMEOUT`], counted from the sending.
    limit: TimerSleep,
}

impl<R> Sent<R> {
    /// Waits for the end of the request. A call that is dropped loses nothing; one that returned is
    /// the last.
    ///
    /// # Errors
    /// As [`Connection::request`].
    pub(crate) async fn answered(&mut self) -> Result<Answered<R>, TransportError> {
        select! {
            // An answer that is there counts, also when the limit passed while nobody waited.
            biased;
            end = &mut self.end => end.map_err(|_| closed())?,
            () = &mut self.limit => Err(TransportError::TimedOut),
        }
    }

    /// Whether the limit of the request is over, for a caller that has its answer.
    pub(crate) fn is_late(&mut self) -> bool {
        self.limit
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_ready()
    }
}

/// What a [`Connection`] asks of its driver.
pub(crate) enum Command<C: ClientCodec> {
    /// Send `request` and answer on `reply`.
    Request {
        request: C::Request,
        reply: Reply<C::Response>,
    },
    /// Open the notify stream of `kind` on the connection and hand it over.
    OpenNotify {
        kind: NotifyKind,
        reply: oneshot::Sender<Result<NotifyStream, OpenFailure>>,
    },
}

/// An authenticated connection to one node that speaks the protocol of `C`.
pub struct Connection<C: ClientCodec> {
    commands: mpsc::Sender<Command<C>>,
    /// The node's peer id, proven by the handshake of this connection.
    peer: PeerId,
    /// The identity this client presents: the driver replaces it when a request has to dial again.
    presented: Arc<Mutex<Presented>>,
    /// The notices of the held notify stream, if one is up (`crate::notify`).
    pub(crate) notices: Option<mpsc::Receiver<()>>,
    /// The floors under which this connection opens no notify stream.
    pub(crate) notify_floors: NotifyFloors,
    /// The driver dials again when the connection is lost.
    dials_again: bool,
}

impl<C: ClientCodec> Connection<C> {
    /// Dials `address` (a multiaddr ending in `/p2p/<peer-id>`) and waits for
    /// the handshake. `offer` holds the ids this connection proposes, newest
    /// first. `admission` says who wrote `address`: it judges every address the
    /// name resolves to, on this dial and on every dial again. `access` is the network that the
    /// connection enters once the node proved its peer id. The dial and
    /// every request are bounded on the tokio timer, which holds no state, so
    /// the connection grows by nothing.
    ///
    /// # Errors
    /// [`TransportError`] for a malformed address, a failed or timed-out dial, a network that the
    /// node did not open.
    pub async fn open(
        address: &str,
        offer: ProtocolOffer,
        admission: Admission,
        access: Access<'_>,
    ) -> Result<Self, TransportError> {
        let node = NodeDial::new(address, offer, admission)?;
        let (peer, again) = (node.peer, access.again());
        let (swarm, connection_id) = node.dial(access).await?;
        let (commands, queue) = mpsc::channel(COMMAND_QUEUE);
        let dials_again = again.is_some();
        let driver = Driver::new(swarm, node, again, queue).up(connection_id);
        let presented = Arc::clone(&driver.presented);
        tokio::spawn(driver.run());
        let mut connection = Self::over(commands, peer, presented);
        connection.dials_again = dials_again;
        Ok(connection)
    }

    /// The handle of the driver that takes `commands`.
    pub(crate) fn over(
        commands: mpsc::Sender<Command<C>>,
        peer: PeerId,
        presented: Arc<Mutex<Presented>>,
    ) -> Self {
        Self {
            commands,
            peer,
            presented,
            notices: None,
            notify_floors: NotifyFloors::newest(),
            dials_again: true,
        }
    }

    /// This connection with `floors` as the lowest versions of the notify protocols that it opens.
    #[must_use]
    pub const fn with_notify_floors(mut self, floors: NotifyFloors) -> Self {
        self.notify_floors = floors;
        self
    }

    /// The node's peer id, as the handshake of this connection proved it.
    #[must_use]
    pub const fn peer(&self) -> &PeerId {
        &self.peer
    }

    /// The peer id this client presents on this connection. It is made fresh
    /// for the connection and shared with no other (ADR 0018 option A, ADR 0021
    /// section 2.13), so the node cannot link two connections by it: a request
    /// that dials again changes it.
    #[must_use]
    pub fn local_peer(&self) -> PeerId {
        read(&self.presented).peer
    }

    /// Whether the connection on which this client presented `peer` is still up.
    pub(crate) fn is_up_as(&self, peer: &PeerId) -> bool {
        let now = read(&self.presented);
        now.up && now.peer == *peer
    }

    /// Whether the connection is lost and nothing dials it again: it proved the account, so its
    /// holder opens another one.
    pub(crate) fn is_spent(&self) -> bool {
        !self.dials_again && !read(&self.presented).up
    }

    /// Sends one request and waits for its response.
    ///
    /// # Errors
    /// [`TransportError::Request`] when the stream fails, or when the node serves none of the ids
    /// of the offer (its cause is then a [`crate::offer::FloorRefusal`] that names the protocol
    /// and the floor); [`TransportError::TimedOut`] when the node does not answer in time.
    pub async fn request(&mut self, request: C::Request) -> Result<C::Response, TransportError> {
        let mut sent = self.send(request).await?;
        Ok(sent.answered().await?.response)
    }

    /// Sends one request and returns without its answer. The limit of the request runs from here.
    ///
    /// # Errors
    /// [`TransportError::Request`] when the driver has ended.
    pub(crate) async fn send(
        &mut self,
        request: C::Request,
    ) -> Result<Sent<C::Response>, TransportError> {
        let (reply, end) = oneshot::channel();
        let limit = limit_from_now(OPERATION_TIMEOUT);
        self.commands
            .send(Command::Request { request, reply })
            .await
            .map_err(|_| closed())?;
        Ok(Sent { end, limit })
    }

    /// Asks the driver for the notify stream of `kind` on this connection.
    ///
    /// # Errors
    /// The [`OpenFailure`] the behaviour reports; [`OpenFailure::Failed`] when the connection is
    /// gone.
    pub(crate) async fn open_notify(&self, kind: NotifyKind) -> Result<NotifyStream, OpenFailure> {
        let (reply, stream) = oneshot::channel();
        self.commands
            .send(Command::OpenNotify { kind, reply })
            .await
            .map_err(|_| OpenFailure::Failed)?;
        stream.await.map_err(|_| OpenFailure::Failed)?
    }
}

/// Where a node is and how it is dialled, on the first dial and on every one after it.
struct NodeDial {
    address: Multiaddr,
    peer: PeerId,
    offer: ProtocolOffer,
    /// Who wrote `address`: every dial again is judged as the first one was.
    admission: Admission,
}

impl NodeDial {
    /// # Errors
    /// [`TransportError::InvalidAddress`] for an address that is none or names no peer id.
    fn new(
        address: &str,
        offer: ProtocolOffer,
        admission: Admission,
    ) -> Result<Self, TransportError> {
        let address: Multiaddr = address
            .parse()
            .map_err(|_| TransportError::InvalidAddress)?;
        let peer = peer_of(&address).ok_or(TransportError::InvalidAddress)?;
        Ok(Self {
            address,
            peer,
            offer,
            admission,
        })
    }

    /// A connection of a new swarm, with a new identity, that sent no request yet.
    async fn connect<C: ClientCodec>(
        &self,
    ) -> Result<(Box<Swarm<Behaviour<C>>>, ConnectionId), TransportError> {
        let mut swarm = Box::new(build_swarm::<C>(&self.offer)?);
        let admission = self.admission.clone();
        let connection = dial_node(&mut swarm, &self.address, self.peer, admission).await?;
        Ok((swarm, connection))
    }

    /// A connection of a new swarm, with a new identity, that entered the network of `access`. An
    /// entry that fails drops the swarm, which closes the connection.
    async fn dial<C: ClientCodec>(
        &self,
        access: Access<'_>,
    ) -> Result<(Box<Swarm<Behaviour<C>>>, ConnectionId), TransportError> {
        let (mut swarm, connection) = self.connect().await?;
        access.enter(&mut swarm, self.peer).await?;
        Ok((swarm, connection))
    }
}

/// The networks of the node at `address` that the account of `signer` is in, asked on a connection
/// of its own, which carries nothing else and closes with the answer.
///
/// # Errors
/// As [`Connection::open`].
pub(crate) async fn networks_of_account(
    address: &str,
    offer: ProtocolOffer,
    admission: Admission,
    signer: AccessSigner<'_>,
) -> Result<AccessList, TransportError> {
    let node = NodeDial::new(address, offer, admission)?;
    let (mut swarm, _) = node.connect::<DirectoryClientCodec>().await?;
    entry::access_list(&mut swarm, node.peer, signer).await
}

/// Dials the node `peer` at `address` on `swarm` and waits for the handshake. The name of the
/// address is looked up here, at every connection, and the lookup is inside the time limit of
/// the dial. Every address it resolved to is judged under `admission` before the swarm dials.
async fn dial_node<C: ClientCodec>(
    swarm: &mut Swarm<Behaviour<C>>,
    address: &Multiaddr,
    peer: PeerId,
    admission: Admission,
) -> Result<ConnectionId, TransportError> {
    timeout(&TokioTimer, OPERATION_TIMEOUT, async {
        let destinations = resolve::destinations(&without_peer(address), admission).await?;
        swarm
            .dial(DialOpts::peer_id(peer).addresses(destinations).build())
            .map_err(resolve::dial_failure)?;
        loop {
            if let Some(outcome) = dialled(swarm.select_next_some().await, &peer) {
                return outcome;
            }
        }
    })
    .await
    .map_err(|_| TransportError::TimedOut)?
}

fn read(presented: &Mutex<Presented>) -> Presented {
    // Every write is one whole value, so a poisoned lock holds a whole value.
    *presented.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The error of a connection whose driver has ended: the connection is closed.
fn closed() -> TransportError {
    TransportError::request(request_response::OutboundFailure::ConnectionClosed)
}

/// The task that polls the swarm of one connection: it sends the requests of its
/// [`Connection`], opens its notify stream and settles each answer.
struct Driver<C: ClientCodec> {
    swarm: Box<Swarm<Behaviour<C>>>,
    /// Where the node is, for a request that finds the connection closed.
    node: NodeDial,
    /// The network that a connection dialled again enters; `None` when none is dialled again.
    again: Option<Access<'static>>,
    /// The identity of `swarm` and whether its connection to the node is up, as [`Connection`]
    /// reads them.
    presented: Arc<Mutex<Presented>>,
    connection_id: ConnectionId,
    queue: mpsc::Receiver<Command<C>>,
    requests: HashMap<OutboundRequestId, Reply<C::Response>>,
    opening: Option<oneshot::Sender<Result<NotifyStream, OpenFailure>>>,
}

impl<C: ClientCodec> Driver<C> {
    /// A driver of `swarm` whose connection to `node` is closed: its first command dials the node
    /// again, into the network of `again`.
    fn new(
        swarm: Box<Swarm<Behaviour<C>>>,
        node: NodeDial,
        again: Option<Access<'static>>,
        queue: mpsc::Receiver<Command<C>>,
    ) -> Self {
        let presented = Arc::new(Mutex::new(Presented {
            peer: *swarm.local_peer_id(),
            up: false,
        }));
        Self {
            swarm,
            node,
            again,
            presented,
            connection_id: ConnectionId::new_unchecked(0),
            queue,
            requests: HashMap::new(),
            opening: None,
        }
    }

    /// This driver once the dial of `connection_id` has authenticated the node.
    fn up(mut self, connection_id: ConnectionId) -> Self {
        self.connection_id = connection_id;
        self.set_up(true);
        self
    }

    /// Tells the [`Connection`] the identity of the swarm and whether its connection is `up`.
    fn set_up(&self, up: bool) {
        let peer = *self.swarm.local_peer_id();
        *self
            .presented
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Presented { peer, up };
    }

    /// Runs until the [`Connection`] is dropped.
    async fn run(mut self) {
        loop {
            tokio::select! {
                command = self.queue.recv() => {
                    let Some(command) = command else { return };
                    self.command(command).await;
                }
                event = self.swarm.select_next_some() => self.event(event),
            }
        }
    }

    async fn command(&mut self, command: Command<C>) {
        match command {
            Command::Request { request, reply } => match self.connected().await {
                Ok(()) => {
                    let id = self
                        .swarm
                        .behaviour_mut()
                        .requests
                        .send_request(&self.node.peer, request);
                    self.requests.insert(id, reply);
                }
                Err(error) => {
                    let _ = reply.send(Err(error));
                }
            },
            Command::OpenNotify { kind, reply } => match self.connected().await {
                Ok(()) => {
                    self.swarm.behaviour_mut().notify.open_stream(
                        self.node.peer,
                        self.connection_id,
                        kind,
                    );
                    self.opening = Some(reply);
                }
                Err(_) => {
                    let _ = reply.send(Err(OpenFailure::Failed));
                }
            },
        }
    }

    /// Makes sure a connection is up. When the last one closed, this dials once more, on a new
    /// swarm with a new identity: a reconnect is a new `PeerId` (ADR 0018 section 3.1), so the
    /// old swarm is dropped with whatever it still held. A dial that fails is the error of the
    /// command that asked, and the next command dials again; there is no retry here. The new
    /// connection enters its network before any request; one that proved the account is not
    /// dialled again.
    async fn connected(&mut self) -> Result<(), TransportError> {
        if read(&self.presented).up {
            return Ok(());
        }
        let again = self.again.as_ref().and_then(Access::again);
        let (swarm, connection_id) = self.node.dial(again.ok_or_else(closed)?).await?;
        self.swarm = swarm;
        self.connection_id = connection_id;
        self.requests.clear();
        self.opening = None;
        self.set_up(true);
        Ok(())
    }

    fn event(&mut self, event: SwarmEvent<BehaviourEvent<C>>) {
        match event {
            SwarmEvent::Behaviour(BehaviourEvent::Requests(event)) => self.settle_request(event),
            SwarmEvent::Behaviour(BehaviourEvent::Notify(event)) => self.settle_notify(event),
            // The swarm listens nowhere and dials one node, so the one connection it
            // ever holds is the one `connection_id` names.
            SwarmEvent::ConnectionClosed { .. } => {
                self.set_up(false);
                if let Some(reply) = self.opening.take() {
                    let _ = reply.send(Err(OpenFailure::Failed));
                }
            }
            _ => {}
        }
    }

    fn settle_request(&mut self, event: request_response::Event<C::Request, C::Response>) {
        let Some(id) = request_id_of(&event) else {
            return;
        };
        if let Some(outcome) = settled_by::<C>(event, id, &self.node.offer)
            && let Some(reply) = self.requests.remove(&id)
        {
            let to = *self.swarm.local_peer_id();
            let _ = reply.send(outcome.map(|response| Answered { response, to }));
        }
    }

    fn settle_notify(&mut self, event: NotifyEvent) {
        let outcome = match event {
            NotifyEvent::Opened(stream) => Ok(stream),
            NotifyEvent::OpenFailed { failure, .. } => Err(failure),
            // This end offers no notify protocol, so the node cannot open one.
            NotifyEvent::Inbound(_) | NotifyEvent::SecondStream { .. } => return,
        };
        if let Some(reply) = self.opening.take() {
            let _ = reply.send(outcome);
        }
    }
}

/// The id of the request that `event` is about, `None` for an event of a request that
/// came from the node (this end serves none).
const fn request_id_of<Req, Res>(
    event: &request_response::Event<Req, Res>,
) -> Option<OutboundRequestId> {
    match event {
        request_response::Event::Message {
            message: request_response::Message::Response { request_id, .. },
            ..
        }
        | request_response::Event::OutboundFailure { request_id, .. } => Some(*request_id),
        request_response::Event::Message {
            message: request_response::Message::Request { .. },
            ..
        }
        | request_response::Event::InboundFailure { .. }
        | request_response::Event::ResponseSent { .. } => None,
    }
}

/// The connection id of the dial of `peer` when `event` settles it, `None` for every other
/// event: a connection to another peer must not end this dial.
fn dialled<E>(event: SwarmEvent<E>, peer: &PeerId) -> Option<Result<ConnectionId, TransportError>> {
    match event {
        SwarmEvent::ConnectionEstablished {
            peer_id,
            connection_id,
            ..
        } if peer_id == *peer => Some(Ok(connection_id)),
        SwarmEvent::OutgoingConnectionError { error, .. } => {
            Some(Err(resolve::dial_failure(error)))
        }
        _ => None,
    }
}

/// The outcome of request `id` when `event` settles it, `None` when the event
/// belongs to another request or is no answer at all: a response or a failure
/// of a different request must not end this one.
fn settled_by<C: ClientCodec>(
    event: request_response::Event<C::Request, C::Response>,
    id: OutboundRequestId,
    offer: &ProtocolOffer,
) -> Option<Result<C::Response, TransportError>> {
    match event {
        request_response::Event::Message {
            message:
                request_response::Message::Response {
                    request_id,
                    response,
                },
            ..
        } if request_id == id => Some(Ok(response)),
        request_response::Event::OutboundFailure {
            request_id,
            error: request_response::OutboundFailure::UnsupportedProtocols,
            ..
        } if request_id == id => Some(Err(TransportError::request(offer.node_below_floor()))),
        // Also after the 10 s that a stream has to agree on its protocol, for a node that is
        // silent.
        request_response::Event::OutboundFailure {
            request_id,
            error: request_response::OutboundFailure::Timeout,
            ..
        } if request_id == id => Some(Err(TransportError::TimedOut)),
        request_response::Event::OutboundFailure {
            request_id, error, ..
        } if request_id == id => Some(Err(TransportError::request(error))),
        _ => None,
    }
}

/// The behaviour that sends the requests of one protocol under the ids of `offer`.
fn requests_of<C: ClientCodec>(offer: &ProtocolOffer) -> request_response::Behaviour<C> {
    request_response::Behaviour::new(
        offer
            .ids()
            .iter()
            .map(|id| (id.clone(), ProtocolSupport::Outbound)),
        request_response::Config::default().with_request_timeout(OPERATION_TIMEOUT),
    )
}

/// Builds a swarm with a fresh identity that speaks the ids of `offer` of one
/// request-response protocol over TCP or QUIC, and opens the notify streams of the node. Both
/// transports take the windows of a client connection from `pigeon_net::transport` (ADR 0021
/// section 2.14, "The client connection"), so that a node cannot make the client hold more than
/// three streams of 256 KiB, whichever transport it dials.
pub(crate) fn build_swarm<C: ClientCodec>(
    offer: &ProtocolOffer,
) -> Result<Swarm<Behaviour<C>>, TransportError> {
    let entry = EntryRequests::new()?;
    let swarm = SwarmBuilder::with_new_identity()
        .with_tokio()
        .with_tcp(tcp::Config::default(), tls::Config::new, || {
            TransportWindows::CLIENT.yamux()
        })
        .map_err(TransportError::build)?
        .with_quic_config(|config| TransportWindows::CLIENT.quic(config))
        .with_behaviour(|_| Behaviour {
            requests: requests_of(offer),
            notify: NotifyBehaviour::new(NotifyRole::Client),
            entry,
        })
        .map_err(TransportError::build)?
        .with_swarm_config(|config| config.with_idle_connection_timeout(IDLE_CONNECTION_TIMEOUT))
        .build();
    Ok(swarm)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{offer::mailbox_offer, resolve::UnnamedDialFailure};
    use libp2p::{
        core::{ConnectedPoint, Endpoint, transport::PortUse},
        swarm::ConnectionId,
    };
    use pigeon_net::mailbox_v1::{MailboxV1ClientCodec, WireRequest, protocol};
    use pigeon_proto::mailbox_v1::{MailboxV1Error, Response};

    fn offer() -> ProtocolOffer {
        mailbox_offer(1).unwrap()
    }

    type MailboxEvent = request_response::Event<WireRequest, Response>;

    /// Two distinct outbound request ids, as a behaviour hands them out.
    fn two_request_ids() -> (OutboundRequestId, OutboundRequestId) {
        let mut behaviour = request_response::Behaviour::<MailboxV1ClientCodec>::new(
            [(protocol(), ProtocolSupport::Outbound)],
            request_response::Config::default(),
        );
        let peer = PeerId::random();
        let first = behaviour.send_request(&peer, WireRequest::Refused(MailboxV1Error::Malformed));
        let second = behaviour.send_request(&peer, WireRequest::Refused(MailboxV1Error::Malformed));
        (first, second)
    }

    fn response_event(request_id: OutboundRequestId) -> MailboxEvent {
        request_response::Event::Message {
            peer: PeerId::random(),
            connection_id: ConnectionId::new_unchecked(0),
            message: request_response::Message::Response {
                request_id,
                response: Response::Put,
            },
        }
    }

    fn failure_event(request_id: OutboundRequestId) -> MailboxEvent {
        request_response::Event::OutboundFailure {
            peer: PeerId::random(),
            connection_id: ConnectionId::new_unchecked(0),
            request_id,
            error: request_response::OutboundFailure::ConnectionClosed,
        }
    }

    /// The event of an outbound connection whose handshake proved `peer_id`.
    fn established_event(peer_id: PeerId, connection: usize) -> SwarmEvent<()> {
        SwarmEvent::ConnectionEstablished {
            peer_id,
            connection_id: ConnectionId::new_unchecked(connection),
            endpoint: ConnectedPoint::Dialer {
                address: Multiaddr::empty(),
                role_override: Endpoint::Dialer,
                port_use: PortUse::Reuse,
            },
            num_established: std::num::NonZeroU32::MIN,
            concurrent_dial_errors: None,
            established_in: Duration::ZERO,
        }
    }

    #[test]
    fn a_connection_to_the_dialled_peer_settles_the_dial_with_its_connection_id() {
        let peer = PeerId::random();
        assert_eq!(
            dialled(established_event(peer, 7), &peer),
            Some(Ok(ConnectionId::new_unchecked(7)))
        );
    }

    #[test]
    fn a_connection_to_another_peer_does_not_settle_the_dial() {
        let (peer, other) = (PeerId::random(), PeerId::random());
        assert_eq!(dialled(established_event(other, 7), &peer), None);
    }

    #[test]
    fn the_response_of_the_request_settles_it() {
        let (id, _) = two_request_ids();
        let outcome = settled_by::<MailboxV1ClientCodec>(response_event(id), id, &offer());
        assert!(matches!(outcome, Some(Ok(Response::Put))));
    }

    #[test]
    fn the_response_of_another_request_does_not_settle_it() {
        let (id, other) = two_request_ids();
        let outcome = settled_by::<MailboxV1ClientCodec>(response_event(other), id, &offer());
        assert!(outcome.is_none());
    }

    #[test]
    fn the_failure_of_the_request_settles_it_with_the_typed_cause() {
        use std::error::Error as _;

        let (id, _) = two_request_ids();
        let outcome = settled_by::<MailboxV1ClientCodec>(failure_event(id), id, &offer());
        let Some(Err(error)) = outcome else {
            panic!("the failure of the request settles it");
        };
        assert!(matches!(error, TransportError::Request(_)), "{error:?}");
        assert!(error.source().is_some());
    }

    #[test]
    fn a_request_that_libp2p_timed_out_ends_as_timed_out() {
        let (id, _) = two_request_ids();
        let event = request_response::Event::OutboundFailure {
            peer: PeerId::random(),
            connection_id: ConnectionId::new_unchecked(0),
            request_id: id,
            error: request_response::OutboundFailure::Timeout,
        };

        let outcome = settled_by::<MailboxV1ClientCodec>(event, id, &offer());

        assert!(matches!(outcome, Some(Err(TransportError::TimedOut))));
    }

    #[test]
    fn a_node_that_serves_no_offered_id_is_refused_with_the_protocol_and_the_floor() {
        use crate::offer::FloorRefusal;

        let (id, _) = two_request_ids();
        let event = request_response::Event::OutboundFailure {
            peer: PeerId::random(),
            connection_id: ConnectionId::new_unchecked(0),
            request_id: id,
            error: request_response::OutboundFailure::UnsupportedProtocols,
        };

        let outcome = settled_by::<MailboxV1ClientCodec>(event, id, &offer());

        let Some(Err(TransportError::Request(cause))) = outcome else {
            panic!("an unsupported protocol settles the request as a failed request");
        };
        assert_eq!(
            cause.inner().downcast_ref::<FloorRefusal>(),
            Some(&FloorRefusal::NodeBelowFloor {
                protocol: "mailbox",
                floor: 1
            })
        );
    }

    #[test]
    fn an_unsupported_protocol_failure_of_another_request_does_not_settle_it() {
        let (id, other) = two_request_ids();
        let event = request_response::Event::OutboundFailure {
            peer: PeerId::random(),
            connection_id: ConnectionId::new_unchecked(0),
            request_id: other,
            error: request_response::OutboundFailure::UnsupportedProtocols,
        };

        let outcome = settled_by::<MailboxV1ClientCodec>(event, id, &offer());

        assert!(outcome.is_none());
    }

    #[test]
    fn the_time_limit_of_another_request_does_not_settle_it() {
        let (id, other) = two_request_ids();
        let event = request_response::Event::OutboundFailure {
            peer: PeerId::random(),
            connection_id: ConnectionId::new_unchecked(0),
            request_id: other,
            error: request_response::OutboundFailure::Timeout,
        };

        let outcome = settled_by::<MailboxV1ClientCodec>(event, id, &offer());

        assert!(outcome.is_none());
    }

    #[test]
    fn the_failure_of_another_request_does_not_settle_it() {
        let (id, other) = two_request_ids();
        let outcome = settled_by::<MailboxV1ClientCodec>(failure_event(other), id, &offer());
        assert!(outcome.is_none());
    }

    #[tokio::test]
    async fn an_address_without_a_peer_id_is_refused() {
        let result = Connection::<MailboxV1ClientCodec>::open(
            "/ip4/127.0.0.1/tcp/4001",
            offer(),
            Admission::Typed,
            Access::public(),
        )
        .await;
        assert_eq!(result.err(), Some(TransportError::InvalidAddress));
    }

    #[tokio::test]
    async fn a_text_that_is_not_a_multiaddr_is_refused() {
        let result = Connection::<MailboxV1ClientCodec>::open(
            "node1:4001",
            offer(),
            Admission::Typed,
            Access::public(),
        )
        .await;
        assert_eq!(result.err(), Some(TransportError::InvalidAddress));
    }

    #[tokio::test]
    async fn a_refused_connection_is_the_refused_state_and_keeps_no_address() {
        // Nothing listens on port 1 of the loopback: the dial is refused.
        let address = format!("/ip4/127.0.0.1/tcp/1/p2p/{}", PeerId::random());

        let result = Connection::<MailboxV1ClientCodec>::open(
            &address,
            offer(),
            Admission::Typed,
            Access::public(),
        )
        .await;

        let error = result.err().expect("the dial of a closed port fails");
        let TransportError::Connect(cause) = &error else {
            panic!("the dial of a closed port is a connect failure: {error:?}");
        };
        assert_eq!(error.to_string(), "cannot connect to the node");
        assert_eq!(
            cause.inner().downcast_ref::<ConnectFailure>(),
            Some(&ConnectFailure::ConnectionRefused),
            "{error:?}"
        );
        assert!(!format!("{error:?}").contains("127.0.0.1"), "{error:?}");
    }

    #[tokio::test]
    async fn a_dial_that_the_swarm_refuses_at_once_is_classified_as_a_later_failure_is() {
        // The kernel accepts the connection and nothing answers, so the first dial stays open.
        let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address: Multiaddr =
            format!("/ip4/127.0.0.1/tcp/{}", silent.local_addr().unwrap().port())
                .parse()
                .unwrap();
        let peer = PeerId::random();
        let mut swarm = build_swarm::<MailboxV1ClientCodec>(&offer()).unwrap();
        let first = DialOpts::peer_id(peer).addresses(vec![address.clone()]);
        swarm.dial(first.build()).unwrap();

        // `Swarm::dial` itself refuses a second dial of a peer that is being dialled.
        let Err(TransportError::Connect(cause)) =
            dial_node(&mut swarm, &address, peer, Admission::Typed).await
        else {
            panic!("a dial that the swarm refuses is a connect failure");
        };

        assert_eq!(
            cause.inner().downcast_ref(),
            Some(&UnnamedDialFailure::NotCarriedOut),
            "{cause:?}"
        );
    }

    use pigeon_net::dial_filter::DialPolicy;
    use pigeon_sdk::node_address::ConnectFailure;

    /// A driver whose connection is closed, so that its next command dials again `address`.
    fn closed_driver(
        address: &str,
        peer: PeerId,
        admission: Admission,
    ) -> Driver<MailboxV1ClientCodec> {
        let (_commands, queue) = mpsc::channel(COMMAND_QUEUE);
        Driver::new(
            Box::new(build_swarm::<MailboxV1ClientCodec>(&offer()).unwrap()),
            NodeDial {
                address: address.parse().unwrap(),
                peer,
                offer: offer(),
                admission,
            },
            Some(Access::public()),
            queue,
        )
    }

    #[tokio::test]
    async fn a_dial_again_refuses_an_address_someone_else_wrote_as_the_first_dial_does() {
        let peer = PeerId::random();
        let address = format!("/ip4/127.0.0.1/tcp/1/p2p/{peer}");
        let admission = Admission::WrittenByOther {
            policy: DialPolicy::Public,
            own_node: None,
        };

        let first = Connection::<MailboxV1ClientCodec>::open(
            &address,
            offer(),
            admission.clone(),
            Access::public(),
        )
        .await;
        let again = closed_driver(&address, peer, admission).connected().await;

        for result in [first.err(), again.err()] {
            let Some(TransportError::Connect(cause)) = result else {
                panic!("an address that the filter refuses is a connect failure: {result:?}");
            };
            assert_eq!(
                cause.inner().downcast_ref::<ConnectFailure>(),
                Some(&ConnectFailure::DestinationRefused),
                "{cause:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_dial_again_of_a_refused_address_of_the_own_node_goes_to_the_typed_address() {
        let peer = PeerId::random();
        let written = format!("/ip4/192.168.1.1/tcp/4001/p2p/{peer}");
        let admission = Admission::WrittenByOther {
            policy: DialPolicy::Public,
            own_node: Some("/ip4/127.0.0.1/tcp/1".parse().unwrap()),
        };

        let again = closed_driver(&written, peer, admission).connected().await;

        let error = again.expect_err("nothing listens on port 1: the dial fails");
        assert_eq!(
            ConnectFailure::of(&error),
            Some(ConnectFailure::ConnectionRefused),
            "{error:?}"
        );
    }

    #[tokio::test]
    async fn a_dial_again_of_a_typed_address_reaches_the_dial_at_loopback() {
        let peer = PeerId::random();
        let address = format!("/ip4/127.0.0.1/tcp/1/p2p/{peer}");

        let again = closed_driver(&address, peer, Admission::Typed)
            .connected()
            .await;

        let Err(TransportError::Connect(cause)) = again else {
            panic!("nothing listens on port 1: the dial fails");
        };
        assert_eq!(
            cause.inner().downcast_ref::<ConnectFailure>(),
            Some(&ConnectFailure::ConnectionRefused),
            "{cause:?}"
        );
    }

    #[test]
    fn the_peer_suffix_is_cut_from_the_address_that_is_dialled() {
        let peer = PeerId::random();
        let address: Multiaddr = format!("/dns/node.example/tcp/4001/p2p/{peer}")
            .parse()
            .unwrap();
        assert_eq!(
            without_peer(&address).to_string(),
            "/dns/node.example/tcp/4001"
        );
    }

    #[test]
    fn an_address_without_a_peer_suffix_is_dialled_as_it_is() {
        let address: Multiaddr = "/dns/node.example/tcp/4001".parse().unwrap();
        assert_eq!(without_peer(&address), address);
    }

    #[test]
    fn the_peer_id_is_read_from_the_address_suffix() {
        let peer = PeerId::random();
        let address: Multiaddr = format!("/ip4/10.0.0.1/tcp/4001/p2p/{peer}")
            .parse()
            .unwrap();
        assert_eq!(peer_of(&address), Some(peer));
    }
}
