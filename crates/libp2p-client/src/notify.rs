// SPDX-License-Identifier: AGPL-3.0-only
//! The notify stream of one connection (ADR 0036 sections 2.2 and 2.3): the subscribe on a stream
//! the connection opened, and the task that holds the stream and tells the receiver of each notice.
//!
//! The stream runs on the connection of the reads and on no other (rule 1): [`Connection`] opens
//! it, so it can only be this connection. The subscribe is signed here from what the port lends for
//! this one call, the mailbox key by reference or a sealed `IntroSigner` (ADR 0028 section 2.4);
//! the node's peer id is the one the handshake proved. After the status `0x00` a task owns the
//! stream: it answers every frame with `0x00`, drops the stream when a frame is outside the
//! protocol or none comes in 60 s, and reports a notice through a channel of one place, so any
//! number of notices that arrive while the receiver reads are one.

use std::{future::Future, io, time::Duration};

use libp2p::{
    futures::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _},
    swarm::Stream,
};
use pigeon_crypto::{
    clock::timeout, mailbox_key::MailboxKey, mailbox_notify_proof::MailboxNotifySubscribe,
    mailbox_proof::MailboxProofError,
};
use pigeon_net::notify::{NotifyStream, OpenFailure};
use pigeon_platform::timer::TokioTimer;
use pigeon_proto::{
    challenge::{CHALLENGE_NONCE_BYTES, ChallengeNonce},
    mailbox_v1::notify::{
        ANSWER_SECONDS, ClientExchange, NodeFrame, NotifyKind, NotifySubscribe, SubscribeStatus,
    },
};
use pigeon_sdk::{
    error::TransportError,
    port::{IntroSigner, NoticeEvent, NotifyError, OwnIntroQueue},
};
use tokio::sync::mpsc;

use crate::transport::{ClientCodec, Connection, OPERATION_TIMEOUT};

/// How long a subscribe may take from the opening of the stream to the status (ADR 0036 section
/// 2.4, "Subscribing": no status in 30 s is Down).
const SUBSCRIBE_TIMEOUT: Duration = OPERATION_TIMEOUT;

/// How long the client waits for a frame before it treats the stream as dropped (ADR 0036 rule 4,
/// "Dead stream").
const FRAME_TIMEOUT: Duration = Duration::from_secs(ANSWER_SECONDS);

impl<C: ClientCodec> Connection<C> {
    /// Opens the notify stream of `kind`, subscribes with the bytes that `sign` makes from the nonce
    /// of the node and the peer id the handshake proved, and holds the stream once the status is
    /// `0x00`.
    ///
    /// Dropping the future leaves no stream: the stream is dropped with it. A connection holds one
    /// stream, so a second call while one is up fails.
    ///
    /// # Errors
    /// [`NotifyError`]: `Unsupported` when the node does not serve the protocol, `Denied` and
    /// `NoCapacity` for the status bytes `0x01` and `0x02`, `Failed` for anything else, among it a
    /// floor above the version of this release (the cause is a [`crate::offer::FloorRefusal`]).
    pub(crate) async fn subscribe(
        &mut self,
        kind: NotifyKind,
        sign: impl FnOnce(&ChallengeNonce, &[u8]) -> Result<NotifySubscribe, MailboxProofError>,
    ) -> Result<(), NotifyError> {
        if self.notices.is_some() {
            return Err(failed(StreamError::AlreadyHeld));
        }
        self.notify_floors
            .admit(kind)
            .map_err(|refusal| NotifyError::Failed(TransportError::connect(refusal)))?;
        let node_peer_id = self.peer().to_bytes();
        let open = async { self.open_notify(kind).await.map_err(unopened) };
        let (stream, exchange) = handshake(open, kind, &node_peer_id, sign).await?;
        let (notices, receiver) = mpsc::channel(1);
        tokio::spawn(hold(stream, exchange, notices));
        self.notices = Some(receiver);
        Ok(())
    }

    /// The next notice of the held stream, or its end.
    pub(crate) async fn next_notice(&mut self) -> NoticeEvent {
        let Some(notices) = self.notices.as_mut() else {
            return NoticeEvent::Ended;
        };
        if notices.recv().await.is_some() {
            NoticeEvent::Notice
        } else {
            self.notices = None;
            NoticeEvent::Ended
        }
    }
}

/// The subscribe of the mailbox of `mailbox_key`, signed for the node whose peer id is
/// `node_peer_id`.
pub(crate) fn mailbox_subscribe(
    mailbox_key: &MailboxKey,
    nonce: &ChallengeNonce,
    node_peer_id: &[u8],
) -> Result<NotifySubscribe, MailboxProofError> {
    MailboxNotifySubscribe::sign(mailbox_key, node_peer_id, nonce)
        .map(|subscribe| NotifySubscribe::Mailbox(subscribe.to_wire()))
}

/// The subscribe of the own intro queue `own`, signed by `signer`. The signer holds the account and
/// device of its profile: a queue it was not made for is refused before anything is written.
pub(crate) fn intro_subscribe(
    own: &OwnIntroQueue,
    signer: IntroSigner<'_>,
    nonce: &ChallengeNonce,
    node_peer_id: &[u8],
) -> Result<NotifySubscribe, MailboxProofError> {
    let subscribe = signer.sign_intro_notify(node_peer_id, nonce)?;
    let names_the_queue = subscribe.account_id() == own.account_id().as_bytes()
        && subscribe.device_id() == own.device_id().get();
    if names_the_queue {
        Ok(NotifySubscribe::Intro(subscribe.to_wire()))
    } else {
        Err(MailboxProofError::Internal)
    }
}

/// A negotiated notify stream: the bytes that move on it, and nothing else of the connection.
trait Wire: Send + 'static {
    type Io: AsyncRead + AsyncWrite + Unpin + Send;

    fn io(&mut self) -> &mut Self::Io;
}

impl Wire for NotifyStream {
    type Io = Stream;

    fn io(&mut self) -> &mut Stream {
        self.stream_mut()
    }
}

/// Opens the stream and runs its handshake within [`SUBSCRIBE_TIMEOUT`] of the start, the open
/// included (ADR 0036 section 2.4, "Subscribing").
async fn handshake<W: Wire>(
    open: impl Future<Output = Result<W, NotifyError>>,
    kind: NotifyKind,
    node_peer_id: &[u8],
    sign: impl FnOnce(&ChallengeNonce, &[u8]) -> Result<NotifySubscribe, MailboxProofError>,
) -> Result<(W, ClientExchange), NotifyError> {
    timeout(&TokioTimer, SUBSCRIBE_TIMEOUT, async {
        let mut wire = open.await?;
        let exchange = subscribe_on(wire.io(), kind, node_peer_id, sign).await?;
        Ok::<_, NotifyError>((wire, exchange))
    })
    .await
    .map_err(|_| NotifyError::Failed(TransportError::TimedOut))?
}

/// The handshake on a negotiated stream: the nonce, the subscribe, the status and the answer to it.
async fn subscribe_on<T>(
    io: &mut T,
    kind: NotifyKind,
    node_peer_id: &[u8],
    sign: impl FnOnce(&ChallengeNonce, &[u8]) -> Result<NotifySubscribe, MailboxProofError>,
) -> Result<ClientExchange, NotifyError>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    let mut nonce = [0_u8; CHALLENGE_NONCE_BYTES];
    io.read_exact(&mut nonce).await.map_err(failed)?;
    let subscribe = sign(&ChallengeNonce::new(nonce), node_peer_id)
        .map_err(|error| NotifyError::Failed(TransportError::Proof(error)))?;
    if subscribe.kind() != kind {
        return Err(failed(StreamError::WrongKind));
    }
    io.write_all(&subscribe.encode()).await.map_err(failed)?;
    io.flush().await.map_err(failed)?;
    let mut byte = [0_u8; 1];
    io.read_exact(&mut byte).await.map_err(failed)?;
    let mut exchange = ClientExchange::new();
    match exchange.read_status(byte[0]).map_err(failed)? {
        SubscribeStatus::Accepted => {}
        SubscribeStatus::Denied => return Err(NotifyError::Denied),
        SubscribeStatus::NoCapacity => return Err(NotifyError::NoCapacity),
    }
    answer(io, &mut exchange).await.map_err(failed)?;
    Ok(exchange)
}

/// Writes the one byte that answers the frame read last.
async fn answer<T>(io: &mut T, exchange: &mut ClientExchange) -> io::Result<()>
where
    T: AsyncWrite + Unpin,
{
    let alive = exchange.write_alive().map_err(io::Error::other)?;
    io.write_all(&[alive]).await?;
    io.flush().await
}

/// Holds an accepted stream: answers each frame, reports a notice, and ends when the stream does,
/// when a frame is outside the protocol, when none comes within [`FRAME_TIMEOUT`], or when the
/// receiver of `notices` is gone. The end drops the stream and `notices`, which the receiver reads
/// as [`NoticeEvent::Ended`].
async fn hold<W: Wire>(mut stream: W, mut exchange: ClientExchange, notices: mpsc::Sender<()>) {
    loop {
        let frame = tokio::select! {
            () = notices.closed() => return,
            frame = timeout(&TokioTimer, FRAME_TIMEOUT, next_frame(stream.io(), &mut exchange)) => frame,
        };
        let Ok(Ok(frame)) = frame else { return };
        if answer(stream.io(), &mut exchange).await.is_err() {
            return;
        }
        if frame == NodeFrame::Notice {
            // A full channel already holds a notice that the receiver has not read: the two are one.
            let _ = notices.try_send(());
        }
    }
}

/// Reads one frame of the node.
async fn next_frame<T>(io: &mut T, exchange: &mut ClientExchange) -> io::Result<NodeFrame>
where
    T: AsyncRead + Unpin,
{
    let mut byte = [0_u8; 1];
    io.read_exact(&mut byte).await?;
    exchange.read_frame(byte[0]).map_err(io::Error::other)
}

/// Why a notify stream was not opened or not used, where no lower layer says.
#[derive(Debug, thiserror::Error)]
enum StreamError {
    /// A second subscribe on a connection that holds a stream.
    #[error("the connection already holds a notify stream")]
    AlreadyHeld,
    /// The signed subscribe is not of the kind of the stream.
    #[error("the subscribe is of another kind than the stream")]
    WrongKind,
    /// The connection could not take the stream or it failed to open.
    #[error("the notify stream could not be opened")]
    NotOpened,
}

/// The failure of a stream that was negotiated and then broke.
fn failed(error: impl std::error::Error + Send + Sync + 'static) -> NotifyError {
    NotifyError::Failed(TransportError::request(error))
}

/// What the behaviour's refusal to open means to the receiver.
fn unopened(failure: OpenFailure) -> NotifyError {
    match failure {
        OpenFailure::Unsupported => NotifyError::Unsupported,
        OpenFailure::TimedOut => NotifyError::Failed(TransportError::TimedOut),
        OpenFailure::ConnectionFull | OpenFailure::Failed => failed(StreamError::NotOpened),
    }
}

#[cfg(test)]
mod tests;
