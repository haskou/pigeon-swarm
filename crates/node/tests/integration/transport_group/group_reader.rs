// SPDX-License-Identifier: AGPL-3.0-only
//! A peer over TCP that reports the key exchange group of each TLS handshake it finishes.
//!
//! No crate outside `pigeon-crypto` names a TLS library (ADR 0004 section 6), so the group is read
//! through the `libp2p` facade: [`GroupReader`] is `libp2p::tls::Config` and nothing else on the
//! wire. The tests of `pigeon-libp2p-client` include this file too.

use libp2p::{
    PeerId, Swarm, SwarmBuilder,
    core::upgrade::{InboundConnectionUpgrade, OutboundConnectionUpgrade, UpgradeInfo},
    futures::{AsyncRead, AsyncWrite, future::BoxFuture},
    identity::Keypair,
    swarm::dummy,
    tcp,
    tls::{self, TlsStream, UpgradeError},
    yamux,
};
use tokio::sync::mpsc;

/// The one group of a Pigeon handshake, as `rustls` names it.
pub const HYBRID_GROUP: &str = "X25519MLKEM768";

/// The TLS upgrade of `libp2p`, which sends the name of the negotiated group to `groups`.
#[derive(Clone)]
struct GroupReader {
    tls: tls::Config,
    groups: mpsc::UnboundedSender<String>,
}

impl GroupReader {
    fn report<C>(&self, stream: &TlsStream<C>) {
        let (_, session) = stream.get_ref();
        let group = session.negotiated_key_exchange_group();
        let name = group.map_or_else(|| "none".to_owned(), |group| format!("{:?}", group.name()));
        // The test may have ended and dropped its receiver.
        let _ = self.groups.send(name);
    }
}

impl UpgradeInfo for GroupReader {
    type Info = <tls::Config as UpgradeInfo>::Info;
    type InfoIter = <tls::Config as UpgradeInfo>::InfoIter;

    fn protocol_info(&self) -> Self::InfoIter {
        self.tls.protocol_info()
    }
}

impl<C> InboundConnectionUpgrade<C> for GroupReader
where
    C: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    type Output = (PeerId, TlsStream<C>);
    type Error = UpgradeError;
    type Future = BoxFuture<'static, Result<Self::Output, Self::Error>>;

    fn upgrade_inbound(self, socket: C, info: Self::Info) -> Self::Future {
        Box::pin(async move {
            let upgraded = self.tls.clone().upgrade_inbound(socket, info).await?;
            self.report(&upgraded.1);
            Ok(upgraded)
        })
    }
}

impl<C> OutboundConnectionUpgrade<C> for GroupReader
where
    C: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    type Output = (PeerId, TlsStream<C>);
    type Error = UpgradeError;
    type Future = BoxFuture<'static, Result<Self::Output, Self::Error>>;

    fn upgrade_outbound(self, socket: C, info: Self::Info) -> Self::Future {
        Box::pin(async move {
            let upgraded = self.tls.clone().upgrade_outbound(socket, info).await?;
            self.report(&upgraded.1);
            Ok(upgraded)
        })
    }
}

/// A swarm over TCP that offers TLS and Yamux and runs no protocol, and the group of each
/// handshake it finishes, as listener or as dialer.
pub fn group_reading_peer(
    keypair: Keypair,
) -> (Swarm<dummy::Behaviour>, mpsc::UnboundedReceiver<String>) {
    let (groups, negotiated) = mpsc::unbounded_channel();
    let swarm = SwarmBuilder::with_existing_identity(keypair)
        .with_tokio()
        .with_tcp(
            tcp::Config::default(),
            |key: &Keypair| tls::Config::new(key).map(|tls| GroupReader { tls, groups }),
            yamux::Config::default,
        )
        .unwrap()
        .with_behaviour(|_| dummy::Behaviour)
        .unwrap()
        .build();
    (swarm, negotiated)
}
