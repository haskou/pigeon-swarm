// SPDX-License-Identifier: AGPL-3.0-only
//! A Retry packet that the socket refuses waits and is sent when there is room (ADR 0009 section
//! 2.5, row c). `quinn` drops it, so a node that sends at full speed answers no new source.
//!
//! The real socket of the listener has a [`GatedSocket`] over it: it refuses on command and notes
//! what it was offered. The listener is polled by hand ([`GatedListener::poll`]), so a test sees
//! what one poll does and whether the listener asked for the next one. Nothing else runs between
//! two polls, because the runtime of a test has one thread.

use std::{
    future::poll_fn,
    io::{self, IoSliceMut},
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll, Wake, Waker},
};

use libp2p::{
    core::{Transport, muxing::StreamMuxer},
    futures::{AsyncReadExt, AsyncWriteExt},
    quic::{
        self,
        quinn::{
            AsyncUdpSocket, UdpPoller,
            udp::{RecvMeta, Transmit},
        },
    },
};
use tokio::{net::UdpSocket, sync::Notify};

use super::{
    ATTEMPTS_PER_BATCH, DIALER_KEY, Datagram, LISTENER_KEY, Listener, PacketKind, QuicTransport,
    RETRIES_PER_POLL, SMALLEST_INITIAL, as_released, connect, first_datagram_of_a_dial_to,
    loopback_socket, quic_address, retry, transport, unknown_version_packet,
    until_the_listener_read_everything, within,
};

/// The most waiting Retry packets that the listener offers in one poll: the turn of one
/// connection of `quinn` 0.11.12 (`MAX_TRANSMIT_DATAGRAMS`).
const WAITING_RETRIES_PER_POLL: usize = 20;
/// More polls than any test needs; a listener that never stops asking ends here.
const POLL_LIMIT: usize = 2_000;

// ---- The socket ----

/// What the socket does with the next datagram.
#[derive(Debug, Clone, Copy)]
enum Gate {
    /// Hands it to the real socket.
    Open,
    /// Refuses it, as a full send buffer does, except a version negotiation answer, which marks
    /// the end of what the listener read ([`until_the_listener_read_everything`]).
    Shut,
    /// Refuses it, whatever it is.
    ShutForAll,
    /// Refuses this many and says each time that there is room, then opens.
    ShutButSaysOpen(usize),
    /// Takes one and refuses the next; `true` when the next one is refused.
    EverySecond(bool),
    /// Fails for this destination, with an error that room does not cure.
    FailsFor(SocketAddr),
}

#[derive(Debug, Clone, Copy)]
struct Offer {
    kind: PacketKind,
    destination: SocketAddr,
    taken: bool,
}

#[derive(Debug)]
struct GateState {
    gate: Gate,
    offers: Vec<Offer>,
    waiting_for_room: Vec<Waker>,
}

/// The handle of a test on the gate of one socket.
#[derive(Debug, Clone)]
struct SocketGate {
    state: Arc<Mutex<GateState>>,
    offered: Arc<Notify>,
}

impl SocketGate {
    fn new(gate: Gate) -> Self {
        Self {
            state: Arc::new(Mutex::new(GateState {
                gate,
                offers: Vec::new(),
                waiting_for_room: Vec::new(),
            })),
            offered: Arc::new(Notify::new()),
        }
    }

    /// Changes the gate and wakes whoever waited for room.
    fn set(&self, gate: Gate) {
        let waiting = {
            let mut state = self.state.lock().unwrap();
            state.gate = gate;
            std::mem::take(&mut state.waiting_for_room)
        };
        waiting.into_iter().for_each(Waker::wake);
    }

    /// The offers since the last call.
    fn take_offers(&self) -> Vec<Offer> {
        std::mem::take(&mut self.state.lock().unwrap().offers)
    }

    /// Returns when the socket was offered `count` datagrams.
    async fn until_offered(&self, count: usize) {
        while self.state.lock().unwrap().offers.len() < count {
            self.offered.notified().await;
        }
    }

    /// The error that this datagram gets, if the gate does not let it through.
    fn refusal(&self, kind: PacketKind, destination: SocketAddr) -> Option<io::ErrorKind> {
        let mut state = self.state.lock().unwrap();
        let (refusal, next) = match state.gate {
            Gate::Shut if kind == PacketKind::VersionNegotiation => (None, Gate::Shut),
            gate @ (Gate::Shut | Gate::ShutForAll) => (Some(io::ErrorKind::WouldBlock), gate),
            Gate::ShutButSaysOpen(left) if kind != PacketKind::VersionNegotiation && left > 0 => (
                Some(io::ErrorKind::WouldBlock),
                Gate::ShutButSaysOpen(left - 1),
            ),
            Gate::EverySecond(true) => (Some(io::ErrorKind::WouldBlock), Gate::EverySecond(false)),
            Gate::EverySecond(false) => (None, Gate::EverySecond(true)),
            Gate::FailsFor(failing) if failing == destination => {
                (Some(io::ErrorKind::HostUnreachable), state.gate)
            }
            gate @ (Gate::Open | Gate::ShutButSaysOpen(_) | Gate::FailsFor(_)) => (None, gate),
        };
        state.gate = next;
        refusal
    }
}

/// The real socket of a listener behind a [`SocketGate`].
#[derive(Debug)]
struct GatedSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    gate: SocketGate,
}

impl AsyncUdpSocket for GatedSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(GatedPoller {
            inner: Arc::clone(&self.inner).create_io_poller(),
            gate: self.gate.clone(),
        })
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        let kind = Datagram::read(transmit.contents).kind;
        let sent = match self.gate.refusal(kind, transmit.destination) {
            Some(error) => Err(error.into()),
            None => self.inner.try_send(transmit),
        };
        self.gate.state.lock().unwrap().offers.push(Offer {
            kind,
            destination: transmit.destination,
            taken: sent.is_ok(),
        });
        self.gate.offered.notify_one();
        sent
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        self.inner.poll_recv(cx, bufs, meta)
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }
}

#[derive(Debug)]
struct GatedPoller {
    inner: Pin<Box<dyn UdpPoller>>,
    gate: SocketGate,
}

impl UdpPoller for GatedPoller {
    fn poll_writable(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        {
            let mut state = self.gate.state.lock().unwrap();
            match state.gate {
                Gate::Shut | Gate::ShutForAll => {
                    state.waiting_for_room.push(cx.waker().clone());
                    return Poll::Pending;
                }
                Gate::ShutButSaysOpen(_) => return Poll::Ready(Ok(())),
                Gate::Open | Gate::EverySecond(_) | Gate::FailsFor(_) => {}
            }
        }
        self.inner.as_mut().poll_writable(cx)
    }
}

// ---- The listener ----

/// Notes that the listener asked to be polled.
#[derive(Debug, Default)]
struct Asked(AtomicBool);

impl Wake for Asked {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::Relaxed);
    }
}

/// A listener with Retry on, over a [`GatedSocket`].
struct GatedListener {
    listener: Listener,
    gate: SocketGate,
    asked: Arc<Asked>,
}

/// Both ends of a connection to a [`GatedListener`], and the transport that dialled.
struct Ends {
    dialled: quic::Connection,
    accepted: quic::Connection,
    _dialer: QuicTransport,
}

impl GatedListener {
    async fn start(gate: Gate) -> Self {
        let gate = SocketGate::new(gate);
        let of_the_socket = gate.clone();
        let listener = Listener::start(LISTENER_KEY, |config| {
            retry(config);
            config.listener_socket = Some(Arc::new(move |inner| {
                Arc::new(GatedSocket {
                    inner,
                    gate: of_the_socket.clone(),
                })
            }));
        })
        .await;
        Self {
            listener,
            gate,
            asked: Arc::default(),
        }
    }

    /// A listener with one connection, and `waiting` Retry packets that the socket refused. The
    /// gate is shut and the offers so far are forgotten.
    async fn with_a_connection_and_waiting_retries(waiting: usize) -> (Self, Ends, Vec<UdpSocket>) {
        let mut listener = Self::start(Gate::Open).await;
        let mut dialer = transport(DIALER_KEY, as_released);
        let address = quic_address(listener.listener.address);
        let (dialled, accepted) = connect(&mut dialer, &mut listener.listener, address).await;
        let ends = Ends {
            dialled: dialled.unwrap().1,
            accepted: accepted.unwrap().1,
            _dialer: dialer,
        };
        listener.gate.set(Gate::Shut);
        let sources = listener.attempts_of_new_sources(waiting).await;
        listener.poll();
        listener.gate.take_offers();
        (listener, ends, sources)
    }

    /// One attempt from each of `count` new sources, read by the listener and answered by nothing
    /// before the next poll. No Retry may wait yet.
    async fn attempts_of_new_sources(&self, count: usize) -> Vec<UdpSocket> {
        let mut sources = Vec::new();
        for attempt in 1..=count {
            let source = loopback_socket().await;
            let initial = first_datagram_of_a_dial_to(&source).await;
            source
                .send_to(&initial, self.listener.address)
                .await
                .unwrap();
            sources.push(source);
            if attempt % ATTEMPTS_PER_BATCH == 0 || attempt == count {
                until_the_listener_read_everything(self.listener.address).await;
            }
        }
        sources
    }

    /// Polls the listener once; no attempt gets past the Retry.
    fn poll(&mut self) {
        self.asked.0.store(false, Ordering::Relaxed);
        let waker = Waker::from(Arc::clone(&self.asked));
        let event = Pin::new(&mut self.listener.transport).poll(&mut Context::from_waker(&waker));
        assert!(event.is_pending(), "a source got past the Retry: {event:?}");
    }

    /// Polls the listener as often as it asks for it, and returns how many Retry packets the
    /// socket took in each poll that offered it something. (The `SelectAll` around the listeners
    /// asks for one more poll after each, in which no listener runs.)
    fn poll_while_it_asks(&mut self) -> Vec<usize> {
        self.gate.take_offers();
        let mut taken = Vec::new();
        for _ in 0..POLL_LIMIT {
            if !self.asked.0.load(Ordering::Relaxed) {
                return taken;
            }
            self.poll();
            let offers = self.gate.take_offers();
            if !offers.is_empty() {
                taken.push(taken_retries(&offers));
            }
        }
        panic!("the listener asks for ever");
    }

    /// What each source got from the listener, and not what its own dial still sent to it. The gate
    /// has to be open.
    async fn answers(&self, sources: &[UdpSocket]) -> Vec<Vec<Datagram>> {
        until_the_listener_read_everything(self.listener.address).await;
        let mut answer = [0_u8; SMALLEST_INITIAL];
        let answers_of = |source: &UdpSocket| {
            let mut answers = Vec::new();
            while let Ok((length, sender)) = source.try_recv_from(&mut answer) {
                if sender == self.listener.address {
                    answers.push(Datagram::read(&answer[..length]));
                }
            }
            answers
        };
        sources.iter().map(answers_of).collect()
    }
}

fn taken_retries(offers: &[Offer]) -> usize {
    offers
        .iter()
        .filter(|offer| offer.kind == PacketKind::Retry && offer.taken)
        .count()
}

fn kinds(answers: &[Datagram]) -> Vec<PacketKind> {
    answers.iter().map(|answer| answer.kind).collect()
}

/// Sends `length` bytes from the end of the listener to the dialler on a new stream, and checks
/// that they arrive whole.
async fn transfer(ends: &mut Ends, length: usize) {
    let bytes: Vec<u8> = (0_u8..251).cycle().take(length).collect();
    let (dialled, accepted) = (&mut ends.dialled, &mut ends.accepted);
    let sending = async {
        let mut stream = poll_fn(|cx| Pin::new(&mut *accepted).poll_outbound(cx)).await?;
        stream.write_all(&bytes).await?;
        stream.close().await?;
        Ok::<_, Box<dyn std::error::Error>>(())
    };
    let receiving = async {
        let mut stream = poll_fn(|cx| Pin::new(&mut *dialled).poll_inbound(cx)).await?;
        let mut received = Vec::new();
        stream.read_to_end(&mut received).await?;
        Ok::<_, Box<dyn std::error::Error>>(received)
    };
    let (sent, received) = within(async { tokio::join!(sending, receiving) }).await;
    let ends = (sent.map_err(|error| error.to_string()), received);
    let arrived_whole = ends.1.as_ref().is_ok_and(|received| *received == bytes);
    assert!(
        ends.0.is_ok() && arrived_whole,
        "sending ended with {:?} and receiving with {:?}",
        ends.0,
        ends.1.map(|received| received.len())
    );
}

// ---- The tests ----

#[tokio::test]
async fn a_retry_that_the_socket_refuses_is_sent_when_there_is_room() {
    let mut listener = GatedListener::start(Gate::Shut).await;
    let source = loopback_socket().await;
    let initial = first_datagram_of_a_dial_to(&source).await;
    source
        .send_to(&initial, listener.listener.address)
        .await
        .unwrap();
    until_the_listener_read_everything(listener.listener.address).await;
    listener.poll();
    // This ends, so the listener sleeps while there is no room.
    listener.poll_while_it_asks();

    listener.gate.set(Gate::Open);
    listener.poll_while_it_asks();

    let answers = listener.answers(&[source]).await.remove(0);
    assert_eq!(kinds(&answers), [PacketKind::Retry]);
    assert!(answers[0].length < initial.len());
}

/// The listener is not polled here: the connection alone brings the waiting packets out.
#[tokio::test]
async fn waiting_retries_leave_one_before_each_datagram_of_a_connection() {
    let (listener, mut ends, _sources) =
        GatedListener::with_a_connection_and_waiting_retries(100).await;

    listener.gate.set(Gate::Open);
    transfer(&mut ends, 200_000).await;

    let offers = listener.gate.take_offers();
    let two_in_a_row = offers
        .windows(2)
        .filter(|pair| pair.iter().all(|offer| offer.kind == PacketKind::Retry))
        .count();
    assert_eq!((two_in_a_row, taken_retries(&offers)), (0, 100));
}

#[tokio::test]
async fn a_full_queue_drops_its_oldest_retry() {
    let mut listener = GatedListener::start(Gate::Shut).await;
    let sources = listener.attempts_of_new_sources(RETRIES_PER_POLL + 1).await;
    listener.poll();
    listener.poll_while_it_asks();

    listener.gate.set(Gate::Open);
    listener.poll_while_it_asks();

    let answers = listener.answers(&sources).await;
    let counts: Vec<usize> = answers.iter().map(Vec::len).collect();
    let mut one_each_but_the_first = vec![1; RETRIES_PER_POLL + 1];
    one_each_but_the_first[0] = 0;
    assert_eq!(counts, one_each_but_the_first);
}

#[tokio::test]
async fn the_listener_sends_twenty_waiting_retries_in_one_poll_and_goes_on_by_itself() {
    let mut listener = GatedListener::start(Gate::Shut).await;
    let _sources = listener
        .attempts_of_new_sources(2 * WAITING_RETRIES_PER_POLL)
        .await;
    listener.poll();

    listener.gate.set(Gate::Open);

    assert_eq!(
        listener.poll_while_it_asks(),
        [WAITING_RETRIES_PER_POLL, WAITING_RETRIES_PER_POLL]
    );
}

#[tokio::test]
async fn a_socket_that_says_writable_and_refuses_does_not_hold_the_listener() {
    let mut listener = GatedListener::start(Gate::ShutButSaysOpen(1_000)).await;
    let sources = listener.attempts_of_new_sources(1).await;
    listener.gate.take_offers();

    listener.poll();

    let offers = listener.gate.take_offers().len();
    assert!(
        offers <= WAITING_RETRIES_PER_POLL,
        "one poll offered {offers} datagrams"
    );
    listener.poll_while_it_asks();
    let answers = listener.answers(&sources).await.remove(0);
    assert_eq!(kinds(&answers), [PacketKind::Retry]);
}

/// The first byte of the answer to an unknown version is random but for two bits, so one in four
/// looks like a Retry to a reader that skips the version.
#[tokio::test]
async fn a_version_negotiation_answer_never_waits() {
    let mut listener = GatedListener::start(Gate::ShutForAll).await;
    let source = loopback_socket().await;
    for sent in 1..=64 {
        source
            .send_to(&unknown_version_packet(), listener.listener.address)
            .await
            .unwrap();
        within(listener.gate.until_offered(sent)).await;
    }

    listener.gate.set(Gate::Open);
    let initial = first_datagram_of_a_dial_to(&source).await;
    source
        .send_to(&initial, listener.listener.address)
        .await
        .unwrap();
    until_the_listener_read_everything(listener.listener.address).await;
    listener.poll();
    listener.poll_while_it_asks();

    let answers = listener.answers(&[source]).await.remove(0);
    assert_eq!(kinds(&answers), [PacketKind::Retry]);
}

#[tokio::test]
async fn a_waiting_retry_that_fails_is_dropped_and_the_connection_goes_on() {
    let (listener, mut ends, sources) =
        GatedListener::with_a_connection_and_waiting_retries(3).await;
    let failing = sources[1].local_addr().unwrap();

    listener.gate.set(Gate::FailsFor(failing));
    transfer(&mut ends, 20_000).await;

    let offers = listener.gate.take_offers();
    let offers_to_it = offers
        .iter()
        .filter(|offer| offer.destination == failing)
        .count();
    assert_eq!(offers_to_it, 1);
    let answers = listener.answers(&sources).await;
    let counts: Vec<usize> = answers.iter().map(Vec::len).collect();
    assert_eq!(counts, [1, 0, 1]);
}

#[tokio::test]
async fn a_stream_arrives_whole_while_retries_wait_and_every_second_send_is_refused() {
    let (listener, mut ends, _sources) =
        GatedListener::with_a_connection_and_waiting_retries(100).await;

    listener.gate.set(Gate::EverySecond(true));
    transfer(&mut ends, 200_000).await;

    assert_eq!(taken_retries(&listener.gate.take_offers()), 100);
}

/// Every datagram that a connection takes for sent while it was not costs it a timeout, and this
/// many end the connection.
#[tokio::test]
async fn a_datagram_behind_a_refused_retry_stays_with_its_connection() {
    const REFUSALS: usize = 1_000;
    let (listener, mut ends, _sources) =
        GatedListener::with_a_connection_and_waiting_retries(1).await;

    listener.gate.set(Gate::ShutButSaysOpen(REFUSALS));
    transfer(&mut ends, 1_000).await;

    let offers = listener.gate.take_offers();
    let (refused, then) = offers.split_at(REFUSALS);
    assert!(
        refused
            .iter()
            .all(|offer| offer.kind == PacketKind::Retry && !offer.taken),
        "a datagram was offered before the Retry that waited"
    );
    let sent: Vec<_> = then[..2].iter().map(|offer| offer.kind).collect();
    assert_eq!(sent, [PacketKind::Retry, PacketKind::Short]);
}

/// A queue that fills every poll of the listener to its bound: the packets that wait still get
/// their turn, and no more than that.
#[tokio::test]
async fn a_queue_longer_than_one_poll_leaves_a_turn_to_the_waiting_retries() {
    let mut listener = GatedListener::start(Gate::Shut).await;
    let _sources = listener.attempts_of_new_sources(2 * RETRIES_PER_POLL).await;
    listener.poll();
    listener.gate.take_offers();

    listener.gate.set(Gate::Open);
    listener.poll();

    assert_eq!(
        taken_retries(&listener.gate.take_offers()),
        WAITING_RETRIES_PER_POLL
    );
}
