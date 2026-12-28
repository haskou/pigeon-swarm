// SPDX-License-Identifier: AGPL-3.0-only
//! The channel between requester and target inside a path: the TLS of every node
//! connection, then one opening frame of each end (ADR 0040 sections 2.3 and
//! 2.4). The requester is the client of the handshake.
//!
//! The TLS configuration takes no expected peer, so each end compares the proven
//! `PeerId` itself before it sends one more byte.

use std::{
    fmt,
    future::Future,
    io,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};

use libp2p::{
    PeerId,
    core::upgrade::{InboundConnectionUpgrade as _, OutboundConnectionUpgrade as _},
    futures::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _},
    identity::Keypair,
    tls,
};
use pigeon_proto::member_forwarding::{
    InnerProtocol, Opening, OpeningBy, OpeningError, PATH_PROOF_BYTES,
};
use tokio::time::timeout;

use crate::blocks::BlockStream;

/// The name that the TLS upgrade takes. Nothing on a path negotiates it.
const TLS: &str = "/tls/1.0.0";

/// What a node thinks of the other end of a path. The handshake proved `proven`
/// before either question.
pub trait PathJudge: Send + Sync {
    /// Whether the key is one that proves something: canonical and not of small
    /// order. Asked before this end sends its opening frame.
    fn admits_key(&self, proven: &PeerId) -> bool;

    /// Whether the gate of this end takes the peer, with its node proof on the
    /// public network. The last question: before the target sends its opening
    /// frame, and before the requester sends a byte of the inner protocol.
    fn admits(&self, proven: &PeerId, proof: Option<&[u8; PATH_PROOF_BYTES]>) -> bool;
}

/// Why a path has no inner channel.
#[derive(Debug)]
pub enum InnerError {
    /// The handshake and the opening frames took too long.
    TimedOut,
    /// The TLS handshake failed.
    Tls(tls::UpgradeError),
    /// The handshake proved another peer than the hop frames named.
    WrongPeer,
    /// The proven key proves nothing.
    Key,
    /// The channel ended before the opening frame.
    Interrupted(io::Error),
    /// The opening frame is refused.
    Opening(OpeningError),
    /// This end does not take the peer.
    NotAdmitted,
}

impl fmt::Display for InnerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TimedOut => "the inner handshake did not end in time",
            Self::Tls(_) => "the inner handshake failed",
            Self::WrongPeer => "the other end of the path is not the node that was named",
            Self::Key => "the key of the other end proves nothing",
            Self::Interrupted(_) => "the inner channel ended before its opening frame",
            Self::Opening(_) => "the opening frame is refused",
            Self::NotAdmitted => "the other end of the path is not admitted",
        })
    }
}

impl std::error::Error for InnerError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Tls(error) => Some(error),
            Self::Interrupted(error) => Some(error),
            Self::Opening(error) => Some(error),
            Self::TimedOut | Self::WrongPeer | Self::Key | Self::NotAdmitted => None,
        }
    }
}

/// This node as an end of a path: its TLS configuration and its own node proof. A
/// clone shares the certificate and its key.
#[derive(Clone)]
pub struct InnerEnd {
    tls: tls::Config,
    proof: Option<[u8; PATH_PROOF_BYTES]>,
    within: Duration,
}

impl InnerEnd {
    /// The end of a node with the key `identity`, and with `proof` on a network
    /// that has node proofs. A handshake with its opening frames has `within`.
    /// It keeps a certificate and its short-lived key, not `identity`.
    ///
    /// # Errors
    /// No certificate could be made.
    pub fn new(
        identity: &Keypair,
        proof: Option<[u8; PATH_PROOF_BYTES]>,
        within: Duration,
    ) -> Result<Self, tls::certificate::GenError> {
        let tls = tls::Config::new(identity)?;
        Ok(Self { tls, proof, within })
    }

    /// Opens the channel to `target` on the joined hops, for `inner`.
    ///
    /// # Errors
    /// [`InnerError`]. Nothing of the inner protocol was sent.
    pub async fn request<S, J>(
        &self,
        path: S,
        target: &PeerId,
        inner: InnerProtocol,
        judge: &J,
    ) -> Result<InnerStream<S>, InnerError>
    where
        S: BlockStream + 'static,
        J: PathJudge,
    {
        let opening = async {
            let handshake = self.tls.clone().upgrade_outbound(path, TLS);
            let (proven, mut path) = handshake.await.map_err(InnerError::Tls)?;
            check_key(&proven, target, judge)?;
            self.say(&mut path, OpeningBy::Requester(inner)).await?;
            let proof = self.hear(&mut path, OpeningBy::Target).await?;
            check_gate(&proven, proof, judge)?;
            Ok(InnerStream { path })
        };
        self.in_time(opening).await
    }

    /// Accepts the channel of `requester`, whom the delivery named, for `inner`.
    ///
    /// # Errors
    /// [`InnerError`]. Nothing of the inner protocol was read.
    pub async fn accept<S, J>(
        &self,
        path: S,
        requester: &PeerId,
        inner: InnerProtocol,
        judge: &J,
    ) -> Result<InnerStream<S>, InnerError>
    where
        S: BlockStream + 'static,
        J: PathJudge,
    {
        let opening = async {
            let handshake = self.tls.clone().upgrade_inbound(path, TLS);
            let (proven, mut path) = handshake.await.map_err(InnerError::Tls)?;
            check_key(&proven, requester, judge)?;
            let proof = self.hear(&mut path, OpeningBy::Requester(inner)).await?;
            check_gate(&proven, proof, judge)?;
            self.say(&mut path, OpeningBy::Target).await?;
            Ok(InnerStream { path })
        };
        self.in_time(opening).await
    }

    /// Runs the handshake with its opening frames, at most for the time of this end.
    async fn in_time<T>(
        &self,
        opening: impl Future<Output = Result<T, InnerError>>,
    ) -> Result<T, InnerError> {
        let opened = timeout(self.within, opening).await;
        opened.unwrap_or(Err(InnerError::TimedOut))
    }

    /// Sends the opening frame of this end.
    async fn say<S>(&self, path: &mut S, by: OpeningBy) -> Result<(), InnerError>
    where
        S: AsyncWrite + Unpin,
    {
        let proof = self.proof;
        let frame = Opening { by, proof }.encode();
        path.write_all(&frame)
            .await
            .map_err(InnerError::Interrupted)?;
        path.flush().await.map_err(InnerError::Interrupted)
    }

    /// Reads the opening frame of the other end, and not one byte more, and gives its
    /// node proof. Both ends are on one network, so it has a proof when this end has.
    async fn hear<S>(
        &self,
        path: &mut S,
        by: OpeningBy,
    ) -> Result<Option<[u8; PATH_PROOF_BYTES]>, InnerError>
    where
        S: AsyncRead + Unpin,
    {
        let has_proofs = self.proof.is_some();
        let mut frame = vec![0; Opening::len_on(has_proofs)];
        path.read_exact(&mut frame)
            .await
            .map_err(InnerError::Interrupted)?;
        let opening = Opening::decode(by, has_proofs, &frame).map_err(InnerError::Opening)?;
        Ok(opening.proof)
    }
}

/// What an end checks before it sends a byte in the channel: that the handshake proved
/// the peer that the hop frames named, with a key that proves something.
fn check_key<J: PathJudge>(proven: &PeerId, named: &PeerId, judge: &J) -> Result<(), InnerError> {
    if proven != named {
        return Err(InnerError::WrongPeer);
    }
    if !judge.admits_key(proven) {
        return Err(InnerError::Key);
    }
    Ok(())
}

/// The last check of an end: its gate.
fn check_gate<J: PathJudge>(
    proven: &PeerId,
    proof: Option<[u8; PATH_PROOF_BYTES]>,
    judge: &J,
) -> Result<(), InnerError> {
    if judge.admits(proven, proof.as_ref()) {
        Ok(())
    } else {
        Err(InnerError::NotAdmitted)
    }
}

/// The inner channel, open at both ends. A path that is cut is an error here and
/// never an end, because only the other end can send the closing alert.
pub struct InnerStream<S> {
    path: tls::TlsStream<S>,
}

impl<S> fmt::Debug for InnerStream<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InnerStream").finish_non_exhaustive()
    }
}

impl<S: BlockStream> BlockStream for InnerStream<S> {
    fn progress(&self) {
        self.path.get_ref().0.progress();
    }
}

impl<S: BlockStream> AsyncRead for InnerStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.path).poll_read(cx, buf)
    }
}

impl<S: BlockStream> AsyncWrite for InnerStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.path).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.path).poll_flush(cx)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.path).poll_close(cx)
    }
}

#[cfg(test)]
mod tests;
