// SPDX-License-Identifier: AGPL-3.0-only
//! Which forwarders a source asks when others are full, when it has more of them than the
//! limits allow, and after a path on which nothing was asked.

use std::{
    future::{pending, ready},
    sync::atomic::AtomicUsize,
};

use libp2p::{
    futures::{
        AsyncReadExt as _, AsyncWriteExt as _, TryStreamExt as _,
        channel::mpsc::{Receiver, Sender, channel},
        stream::IntoAsyncRead,
    },
    identity::Keypair,
};

use super::{
    super::{ForwardingSettings, PathNetwork, answer_hop, read_hop},
    *,
};

const WITHIN: Duration = Duration::from_secs(5);
const REQUESTER: u8 = 3;
const TARGET: u8 = 4;
const QUESTION: &[u8; 10] = b"a question";
const ANSWER: &[u8; 9] = b"an answer";

fn key(seed: u8) -> Keypair {
    Keypair::ed25519_from_bytes([seed; 32]).expect("a key")
}

fn peer(seed: u8) -> PeerId {
    key(seed).public().to_peer_id()
}

fn end(seed: u8) -> InnerEnd {
    InnerEnd::new(&key(seed), None, WITHIN).expect("a certificate")
}

/// How often one end of a stream was flushed and closed.
#[derive(Debug, Default)]
struct Calls {
    flushed: AtomicUsize,
    closed: AtomicUsize,
}

impl Calls {
    fn counts(&self) -> [usize; 2] {
        [&self.flushed, &self.closed].map(|calls| calls.load(Ordering::Relaxed))
    }
}

/// One end of a stream in memory, which takes one write ahead of its reader.
#[derive(Debug)]
struct End {
    calls: Arc<Calls>,
    read: IntoAsyncRead<Receiver<io::Result<Vec<u8>>>>,
    write: Sender<io::Result<Vec<u8>>>,
}

fn pipe() -> (End, End) {
    let (to_right, from_left) = channel(0);
    let (to_left, from_right) = channel(0);
    let end = |read: Receiver<_>, write| End {
        calls: Arc::default(),
        read: read.into_async_read(),
        write,
    };
    (end(from_right, to_right), end(from_left, to_left))
}

impl BlockStream for End {
    fn progress(&self) {}
}

impl AsyncRead for End {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.read).poll_read(cx, buf)
    }
}

impl AsyncWrite for End {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        std::task::ready!(self.write.poll_ready(cx)).map_err(io::Error::other)?;
        let sent = self.write.start_send(Ok(buf.to_vec()));
        Poll::Ready(sent.map(|()| buf.len()).map_err(io::Error::other))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.calls.flushed.fetch_add(1, Ordering::Relaxed);
        Poll::Ready(Ok(()))
    }

    fn poll_close(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.calls.closed.fetch_add(1, Ordering::Relaxed);
        self.write.close_channel();
        Poll::Ready(Ok(()))
    }
}

/// Takes everybody: the handshake proved who it is.
struct Anybody;

impl PathJudge for Anybody {
    fn admits_key(&self, _: &PeerId) -> bool {
        true
    }

    fn admits(&self, _: &PeerId, _: Option<&[u8; 9]>) -> bool {
        true
    }
}

/// Forwarders that all join a path to the target, or that nobody reaches. The target
/// answers one question.
struct Hops {
    are_there: bool,
    asked: Mutex<Vec<PeerId>>,
    /// Those of the last hop that was opened.
    calls: Mutex<Arc<Calls>>,
}

impl ForwarderHops for Hops {
    type Stream = End;

    fn open(&self, forwarder: PeerId) -> impl Future<Output = Result<End, OpenFailure>> + Send {
        lock(&self.asked).push(forwarder);
        if !self.are_there {
            return ready(Err(OpenFailure::Failed));
        }
        let (near, mut far) = pipe();
        *self.calls.lock().expect("no panic") = Arc::clone(&near.calls);
        tokio::spawn(async move {
            read_hop(&mut far, WITHIN).await.expect("a request");
            answer_hop(&mut far, HopCode::Ok).await.expect("room");
            let (own, requester) = (end(TARGET), peer(REQUESTER));
            let accepted = own.accept(far, &requester, InnerProtocol::Blocks, &Anybody);
            let mut channel = accepted.await.expect("a channel");
            let mut question = [0; QUESTION.len()];
            if channel.read_exact(&mut question).await.is_ok() {
                assert_eq!(&question, QUESTION);
                channel.write_all(ANSWER).await.expect("room");
                channel.flush().await.expect("room");
            }
            pending::<()>().await;
        });
        ready(Ok(near))
    }
}

/// The way to the target through `forwarders`, for a node that takes `links` of them.
fn source(
    forwarders: &[u8],
    links: u32,
    are_there: bool,
    own: &OwnPaths,
) -> ForwardedSource<Hops, Anybody> {
    let mut settings = ForwardingSettings::of(PathNetwork::Private, 4);
    settings.links = links;
    let limits = ForwardingLimits::new(settings, WITHIN, 4).expect("values in their ranges");
    ForwardedSource::new(
        peer(TARGET),
        forwarders.iter().copied().map(peer).collect(),
        Hops {
            are_there,
            asked: Mutex::default(),
            calls: Mutex::default(),
        },
        end(REQUESTER),
        Anybody,
        own.clone(),
        &limits,
    )
}

fn asked(source: &ForwardedSource<Hops, Anybody>) -> Vec<PeerId> {
    lock(&source.hops.asked).clone()
}

#[tokio::test(start_paused = true)]
async fn no_more_forwarders_are_tried_than_the_limits_have() {
    let source = source(&[10, 11, 12], 1, false, &OwnPaths::default());
    assert_eq!(source.streams(), 1);
    let failure = source.open().await.err();
    assert_eq!(failure, Some(OpenFailure::Unsupported));
    assert_eq!(asked(&source), [peer(10)]);
}

/// Another transfer from the same target has the path through the first one.
#[tokio::test(start_paused = true)]
async fn a_forwarder_that_is_in_use_is_left_for_later_and_the_next_one_is_asked() {
    let own = OwnPaths::default();
    let held = own.take(peer(TARGET), peer(10)).expect("a place");
    let source = source(&[10, 11], 8, false, &own);
    let failure = source.open().await.err();
    assert_eq!(failure, Some(OpenFailure::ConnectionFull));
    assert_eq!(asked(&source), [peer(11)]);

    drop(held);
    let failure = source.open().await.err();
    assert_eq!(failure, Some(OpenFailure::Unsupported));
    assert_eq!(asked(&source), [peer(11), peer(10)]);
}

/// The transfer had no range left for the path, which is no failure of its forwarder.
#[tokio::test(start_paused = true)]
async fn a_path_on_which_nothing_was_asked_leaves_its_forwarder_in() {
    let source = source(&[10], 8, true, &OwnPaths::default());
    for _ in 0..2 {
        let unused = source.open().await.expect("a path");
        let shown = format!("{unused:?}");
        assert!(shown.contains("InnerStream { .. }"), "{shown}");
    }
    assert_eq!(asked(&source), [peer(10); 2]);
}

#[tokio::test(start_paused = true)]
async fn a_path_carries_the_bytes_the_flushes_and_the_end_of_its_caller() {
    let source = source(&[10], 8, true, &OwnPaths::default());
    let mut path = source.open().await.expect("a path");
    let hop = Arc::clone(&*source.hops.calls.lock().expect("no panic"));

    path.write_all(QUESTION).await.expect("room");
    let [flushed, closed] = hop.counts();
    path.flush().await.expect("room");
    assert!(hop.counts()[0] > flushed, "the hop was flushed");

    let mut answer = [0; 32];
    let reading = timeout(WITHIN, path.read(&mut answer)).await;
    let length = reading.expect("no wait").expect("an answer");
    assert_eq!(&answer[..length], ANSWER);

    assert_eq!(closed, 0);
    path.close().await.expect("an end");
    assert_eq!(hop.counts()[1], 1, "the hop was closed");
}
