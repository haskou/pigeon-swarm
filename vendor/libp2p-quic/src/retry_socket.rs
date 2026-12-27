// pigeon: Q-R, new file.
//! The socket of a listener that sends Retry packets.
//!
//! `quinn` offers a Retry to the socket once and drops it when the send buffer is full (`respond`
//! in its `endpoint.rs`), while a connection keeps its datagram and waits for room. One busy
//! connection fills the buffer, so a new source would get no answer. This socket keeps a refused
//! Retry and offers it again: one before each other datagram, and some in each poll of the
//! listener.

use std::{
    collections::VecDeque,
    fmt, io,
    io::IoSliceMut,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    task::{Context, Poll},
};

use quinn::{
    AsyncUdpSocket, UdpPoller,
    udp::{RecvMeta, Transmit},
};

use crate::transport::MAX_RETRIES_PER_POLL;

/// Most waiting Retry packets that the listener offers in one poll: `MAX_TRANSMIT_DATAGRAMS` of
/// `quinn` 0.11.12 (`src/connection.rs`), the turn of one connection.
const MAX_WAITING_PER_POLL: usize = 20;

struct WaitingRetry {
    destination: SocketAddr,
    src_ip: Option<IpAddr>,
    contents: Vec<u8>,
}

/// What became of the offer of the oldest waiting packet.
enum Offer {
    NoneWaits,
    /// It was sent, or failed for a reason that room does not cure.
    Gone,
    /// There is no room; it still waits.
    Refused,
}

/// Holds at most [`MAX_RETRIES_PER_POLL`] packets, so a full poll of the listener loses none. A
/// new one takes the place of the oldest, whose source is the likeliest to have given up.
pub(crate) struct RetrySocket {
    inner: Arc<dyn AsyncUdpSocket>,
    /// Locked for one send at a time, because every connection of the listener sends through it.
    waiting: Mutex<VecDeque<WaitingRetry>>,
}

impl RetrySocket {
    pub(crate) fn new(inner: Arc<dyn AsyncUdpSocket>) -> Self {
        Self {
            inner,
            waiting: Mutex::default(),
        }
    }

    fn waiting(&self) -> MutexGuard<'_, VecDeque<WaitingRetry>> {
        self.waiting.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn offer_oldest(&self) -> Offer {
        let mut waiting = self.waiting();
        let Some(oldest) = waiting.front() else {
            return Offer::NoneWaits;
        };
        let sent = self.inner.try_send(&Transmit {
            destination: oldest.destination,
            ecn: None,
            contents: &oldest.contents,
            segment_size: None,
            src_ip: oldest.src_ip,
        });
        if is_refused(&sent) {
            return Offer::Refused;
        }
        waiting.pop_front();
        Offer::Gone
    }

    /// Sends a new Retry, or keeps it when others wait or there is no room.
    fn send_or_keep(&self, retry: &Transmit<'_>) -> io::Result<()> {
        let mut waiting = self.waiting();
        if waiting.is_empty() {
            let sent = self.inner.try_send(retry);
            if !is_refused(&sent) {
                return sent;
            }
        }
        if waiting.len() == MAX_RETRIES_PER_POLL {
            waiting.pop_front();
        }
        waiting.push_back(WaitingRetry {
            destination: retry.destination,
            src_ip: retry.src_ip,
            contents: retry.contents.to_vec(),
        });
        Ok(())
    }
}

/// Whether the socket had no room. `quinn` ends a connection on any other error.
fn is_refused(sent: &io::Result<()>) -> bool {
    matches!(sent, Err(error) if error.kind() == io::ErrorKind::WouldBlock)
}

/// Long header, fixed bit, type 3 (RFC 9000 section 17.2.5). Version 0 is a Version Negotiation
/// packet, whose other first bits are random (section 17.2.1).
fn is_retry(datagram: &[u8]) -> bool {
    let first_bits = datagram.first().map(|first| first & 0xf0);
    let version = datagram.get(1..5);
    first_bits == Some(0xf0) && version.is_some_and(|version| version != [0; 4])
}

impl AsyncUdpSocket for RetrySocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Arc::clone(&self.inner).create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        if is_retry(transmit.contents) {
            return self.send_or_keep(transmit);
        }
        match self.offer_oldest() {
            Offer::Refused => Err(io::ErrorKind::WouldBlock.into()),
            Offer::NoneWaits | Offer::Gone => self.inner.try_send(transmit),
        }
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

    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

/// The count only: the packets hold the addresses of sources and their tokens, and `quinn` prints
/// the socket with its endpoint.
impl fmt::Debug for RetrySocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RetrySocket")
            .field("waiting", &self.waiting().len())
            .finish_non_exhaustive()
    }
}

/// The turn of the waiting packets in a poll of the listener, for a time when no connection sends.
pub(crate) struct RetrySender {
    socket: Arc<RetrySocket>,
    poller: Pin<Box<dyn UdpPoller>>,
}

impl RetrySender {
    pub(crate) fn new(socket: Arc<RetrySocket>) -> Self {
        let poller = Arc::clone(&socket).create_io_poller();
        Self { socket, poller }
    }

    /// Offers a bounded number of waiting packets, and has `cx` woken when more can be offered.
    pub(crate) fn poll_send(&mut self, cx: &mut Context<'_>) {
        for _ in 0..MAX_WAITING_PER_POLL {
            match self.socket.offer_oldest() {
                Offer::NoneWaits => return,
                Offer::Gone => {}
                Offer::Refused => {
                    // A socket can say that it is writable and refuse all the same, so a loop
                    // here could hold the task that polls every transport.
                    if let Poll::Ready(Ok(())) = self.poller.as_mut().poll_writable(cx) {
                        cx.waker().wake_by_ref();
                    }
                    return;
                }
            }
        }
        if !self.socket.waiting().is_empty() {
            cx.waker().wake_by_ref();
        }
    }
}
