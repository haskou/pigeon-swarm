// SPDX-License-Identifier: AGPL-3.0-only
//! The end of a connection through a circuit relay (networks design section 4.3.5). Both
//! ends run TLS 1.3 with each other through the relay, and each end counts the bytes and
//! the time of the circuit itself, because the relay is a stranger.
//!
//! [`CircuitUpgrade`] is the one security upgrade of such a connection, and
//! [`circuit_yamux`] its multiplexer.

use std::{
    io,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use libp2p::{
    PeerId,
    core::upgrade::{InboundConnectionUpgrade, OutboundConnectionUpgrade, UpgradeInfo},
    futures::{AsyncRead, AsyncWrite, future::BoxFuture, ready},
    identity::Keypair,
    tls, yamux,
};
use tokio::time::Sleep;

use crate::transport::yamux_config;

/// The streams of a relayed connection, both directions together: the node proof, the four
/// of `identify` and one for hole punching.
pub const CIRCUIT_STREAMS: usize = 6;

/// What one end lets through a circuit: the most that a relay of ours may be set to.
const CIRCUIT_BYTES: u64 = 128 * 1024;
/// The life of a circuit at its end, which is also the one that a relay of ours gives it.
const CIRCUIT_LIFE: Duration = Duration::from_secs(30);

/// How much one end lets through a circuit, and for how long.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CircuitLimits {
    /// Bytes, both directions together.
    pub bytes: u64,
    /// Time from the start of the security handshake to the end.
    pub life: Duration,
}

impl Default for CircuitLimits {
    /// 128 KiB and 30 seconds.
    fn default() -> Self {
        Self {
            bytes: CIRCUIT_BYTES,
            life: CIRCUIT_LIFE,
        }
    }
}

/// TLS 1.3 with X25519MLKEM768 over a circuit that is counted.
#[derive(Clone)]
pub struct CircuitUpgrade {
    tls: tls::Config,
    limits: CircuitLimits,
    relayed_bytes: Arc<AtomicU64>,
}

impl CircuitUpgrade {
    /// The upgrade of a node with the key `keypair`. Every byte of its circuits adds to
    /// `relayed_bytes`.
    ///
    /// # Errors
    /// The error of `libp2p` when it cannot make the certificate of the node.
    pub fn new(
        keypair: &Keypair,
        limits: CircuitLimits,
        relayed_bytes: Arc<AtomicU64>,
    ) -> Result<Self, tls::certificate::GenError> {
        Ok(Self {
            tls: tls::Config::new(keypair)?,
            limits,
            relayed_bytes,
        })
    }

    /// `circuit` with the limits and the counter of this node.
    fn metered<C>(&self, circuit: C) -> MeteredCircuit<C> {
        MeteredCircuit::new(circuit, self.limits, Arc::clone(&self.relayed_bytes))
    }
}

impl UpgradeInfo for CircuitUpgrade {
    type Info = <tls::Config as UpgradeInfo>::Info;
    type InfoIter = <tls::Config as UpgradeInfo>::InfoIter;

    fn protocol_info(&self) -> Self::InfoIter {
        self.tls.protocol_info()
    }
}

impl<C> InboundConnectionUpgrade<C> for CircuitUpgrade
where
    C: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    type Output = (PeerId, tls::TlsStream<MeteredCircuit<C>>);
    type Error = tls::UpgradeError;
    type Future = BoxFuture<'static, Result<Self::Output, Self::Error>>;

    fn upgrade_inbound(self, circuit: C, info: Self::Info) -> Self::Future {
        let circuit = self.metered(circuit);
        self.tls.upgrade_inbound(circuit, info)
    }
}

impl<C> OutboundConnectionUpgrade<C> for CircuitUpgrade
where
    C: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    type Output = (PeerId, tls::TlsStream<MeteredCircuit<C>>);
    type Error = tls::UpgradeError;
    type Future = BoxFuture<'static, Result<Self::Output, Self::Error>>;

    fn upgrade_outbound(self, circuit: C, info: Self::Info) -> Self::Future {
        let circuit = self.metered(circuit);
        self.tls.upgrade_outbound(circuit, info)
    }
}

/// The multiplexer of a relayed connection, which ends it at one stream above
/// [`CIRCUIT_STREAMS`].
#[must_use]
pub fn circuit_yamux() -> yamux::Config {
    yamux_config(CIRCUIT_STREAMS)
}

/// A circuit that ends with an error at its byte limit and at the end of its life, also when
/// nothing moves on it.
///
/// Exactly the bytes of the limit pass, and an end of the stream right behind them is one.
/// After either end everything fails, closing too: a relay that takes no more bytes cannot
/// keep the connection, and its place at this node, beyond the life of the circuit.
pub struct MeteredCircuit<C> {
    circuit: C,
    life: Pin<Box<Sleep>>,
    left: u64,
    over_limit: bool,
    relayed_bytes: Arc<AtomicU64>,
}

impl<C> MeteredCircuit<C> {
    /// `circuit` from now on. Every byte that it carries adds to `relayed_bytes`.
    ///
    /// # Panics
    /// Outside of a Tokio runtime, which keeps the time.
    #[must_use]
    pub fn new(circuit: C, limits: CircuitLimits, relayed_bytes: Arc<AtomicU64>) -> Self {
        Self {
            circuit,
            life: Box::pin(tokio::time::sleep(limits.life)),
            left: limits.bytes,
            over_limit: false,
            relayed_bytes,
        }
    }

    /// Fails when the circuit is over, and wakes the task when its life ends.
    fn check_open(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        if self.over_limit {
            return Err(io::ErrorKind::QuotaExceeded.into());
        }
        match self.life.as_mut().poll(cx) {
            Poll::Ready(()) => Err(io::ErrorKind::TimedOut.into()),
            Poll::Pending => Ok(()),
        }
    }

    /// How many of `wanted` bytes the limit still allows.
    fn allowed(&self, wanted: usize) -> usize {
        usize::try_from(self.left).map_or(wanted, |left| wanted.min(left))
    }

    /// The circuit carried `bytes` more, at most what [`Self::allowed`] said.
    fn carried(&mut self, bytes: usize) {
        let bytes = bytes as u64;
        self.left = self.left.saturating_sub(bytes);
        self.relayed_bytes
            .update(Ordering::Relaxed, Ordering::Relaxed, |sum| {
                sum.saturating_add(bytes)
            });
    }

    /// Ends the circuit, because a byte came that is above its limit.
    fn end_at_limit(&mut self) -> io::Error {
        self.over_limit = true;
        io::ErrorKind::QuotaExceeded.into()
    }
}

impl<C: AsyncRead + Unpin> MeteredCircuit<C> {
    /// Waits for what stands behind the last byte of the limit: the end of the stream, or
    /// one byte more, which ends the circuit and is not counted.
    fn poll_behind_limit(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        let mut beyond = [0];
        match ready!(Pin::new(&mut self.circuit).poll_read(cx, &mut beyond))? {
            0 => Poll::Ready(Ok(0)),
            _ => Poll::Ready(Err(self.end_at_limit())),
        }
    }
}

impl<C: AsyncRead + Unpin> AsyncRead for MeteredCircuit<C> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        self.check_open(cx)?;
        let most = self.allowed(bytes.len());
        if most == 0 && !bytes.is_empty() {
            return self.poll_behind_limit(cx);
        }
        let read = ready!(Pin::new(&mut self.circuit).poll_read(cx, &mut bytes[..most]))?;
        self.carried(read);
        Poll::Ready(Ok(read))
    }
}

impl<C: AsyncWrite + Unpin> AsyncWrite for MeteredCircuit<C> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.check_open(cx)?;
        let most = self.allowed(bytes.len());
        if most == 0 && !bytes.is_empty() {
            return Poll::Ready(Err(self.end_at_limit()));
        }
        let written = ready!(Pin::new(&mut self.circuit).poll_write(cx, &bytes[..most]))?;
        self.carried(written);
        Poll::Ready(Ok(written))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.check_open(cx)?;
        Pin::new(&mut self.circuit).poll_flush(cx)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.check_open(cx)?;
        Pin::new(&mut self.circuit).poll_close(cx)
    }
}

#[cfg(test)]
mod end_tests;
#[cfg(test)]
mod tests;
