// SPDX-License-Identifier: AGPL-3.0-only
//! The upgrades that put the proof stream beside the protocols of the gated
//! behaviours (ADR 0034 section 2.4).
//!
//! [`GateInbound`] offers the proof protocol and the inner protocols that the
//! class of the connection allows at the moment a stream arrives, and reports
//! the kind of the protocol that the negotiation chose. [`GateOutbound`] carries
//! either an outbound request of an inner behaviour or the proof stream that
//! this node opens as the dialer. Neither reads a byte of the stream itself.

use std::vec;

use libp2p::{
    core::upgrade::{InboundUpgrade, OutboundUpgrade, UpgradeInfo},
    futures::{FutureExt as _, future::BoxFuture},
    swarm::{
        Stream,
        handler::{InboundUpgradeSend, OutboundUpgradeSend, UpgradeInfoSend},
    },
};

use super::{
    class::{ClassState, StreamKind, stream_kind},
    codec::PROTOCOL_ID,
};

/// Which kinds of inbound protocol are offered to a new stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Listen {
    proof: bool,
    client: bool,
    other: bool,
}

impl Listen {
    /// What `state` offers now.
    #[must_use]
    pub const fn of(state: &ClassState) -> Self {
        Self {
            proof: state.listens_for(StreamKind::Proof),
            client: state.listens_for(StreamKind::Client),
            other: state.listens_for(StreamKind::Other),
        }
    }

    /// Whether protocols of `kind` are offered.
    #[must_use]
    #[deny(clippy::wildcard_enum_match_arm)]
    pub const fn offers(self, kind: StreamKind) -> bool {
        match kind {
            StreamKind::Proof => self.proof,
            StreamKind::Client => self.client,
            StreamKind::Other => self.other,
        }
    }
}

/// The protocol of an inbound stream: the proof exchange, or one of the inner
/// upgrade.
#[derive(Debug, Clone)]
pub enum InboundInfo<I> {
    /// `/pigeon/node-proof/1`.
    Proof,
    /// A protocol of the inner upgrade.
    Inner(I),
}

impl<I: AsRef<str>> AsRef<str> for InboundInfo<I> {
    fn as_ref(&self) -> &str {
        match self {
            Self::Proof => PROTOCOL_ID,
            Self::Inner(info) => info.as_ref(),
        }
    }
}

/// An inbound stream whose protocol is negotiated, with the kind that decides
/// its fate.
pub enum Admitted<O> {
    /// A proof stream.
    Proof(Stream),
    /// A stream of an inner protocol, with the upgrade output the inner handler
    /// expects.
    Inner {
        /// The kind of the protocol that the negotiation chose.
        kind: StreamKind,
        /// What the inner upgrade made of the stream.
        output: O,
    },
}

/// The inbound upgrade of the gated handler: the proof protocol and the inner
/// protocols that [`Listen`] offers.
pub struct GateInbound<U> {
    listen: Listen,
    inner: U,
}

impl<U> GateInbound<U> {
    /// The upgrade that offers `listen` of `inner`.
    #[must_use]
    pub const fn new(listen: Listen, inner: U) -> Self {
        Self { listen, inner }
    }
}

impl<U: InboundUpgradeSend> UpgradeInfo for GateInbound<U> {
    type Info = InboundInfo<U::Info>;
    type InfoIter = vec::IntoIter<Self::Info>;

    fn protocol_info(&self) -> Self::InfoIter {
        let mut offered = Vec::new();
        if self.listen.offers(StreamKind::Proof) {
            offered.push(InboundInfo::Proof);
        }
        offered.extend(
            UpgradeInfoSend::protocol_info(&self.inner)
                .filter(|info| self.listen.offers(stream_kind(info.as_ref())))
                .map(InboundInfo::Inner),
        );
        offered.into_iter()
    }
}

impl<U: InboundUpgradeSend> InboundUpgrade<Stream> for GateInbound<U> {
    type Output = Admitted<U::Output>;
    type Error = U::Error;
    type Future = BoxFuture<'static, Result<Self::Output, Self::Error>>;

    fn upgrade_inbound(self, socket: Stream, info: Self::Info) -> Self::Future {
        match info {
            InboundInfo::Proof => std::future::ready(Ok(Admitted::Proof(socket))).boxed(),
            InboundInfo::Inner(info) => {
                let kind = stream_kind(info.as_ref());
                let upgraded = InboundUpgradeSend::upgrade_inbound(self.inner, socket, info);
                async move {
                    upgraded
                        .await
                        .map(|output| Admitted::Inner { kind, output })
                }
                .boxed()
            }
        }
    }
}

/// The protocol of an outbound stream.
#[derive(Debug, Clone)]
pub enum OutboundInfo<I> {
    /// `/pigeon/node-proof/1`.
    Proof,
    /// A protocol of an inner upgrade.
    Inner(I),
}

impl<I: AsRef<str>> AsRef<str> for OutboundInfo<I> {
    fn as_ref(&self) -> &str {
        match self {
            Self::Proof => PROTOCOL_ID,
            Self::Inner(info) => info.as_ref(),
        }
    }
}

/// An outbound stream whose protocol is negotiated.
pub enum Dialed<O> {
    /// The proof stream this node opened.
    Proof(Stream),
    /// A stream of an inner behaviour, as its upgrade made it.
    Inner(O),
}

/// The outbound upgrade of the gated handler: the proof stream, or a request of
/// an inner behaviour.
pub enum GateOutbound<U> {
    /// The proof stream.
    Proof,
    /// An inner request.
    Inner(U),
}

impl<U: OutboundUpgradeSend> UpgradeInfo for GateOutbound<U> {
    type Info = OutboundInfo<U::Info>;
    type InfoIter = vec::IntoIter<Self::Info>;

    fn protocol_info(&self) -> Self::InfoIter {
        match self {
            Self::Proof => vec![OutboundInfo::Proof],
            Self::Inner(inner) => UpgradeInfoSend::protocol_info(inner)
                .map(OutboundInfo::Inner)
                .collect(),
        }
        .into_iter()
    }
}

impl<U: OutboundUpgradeSend> OutboundUpgrade<Stream> for GateOutbound<U> {
    type Output = Dialed<U::Output>;
    type Error = U::Error;
    type Future = BoxFuture<'static, Result<Self::Output, Self::Error>>;

    fn upgrade_outbound(self, socket: Stream, info: Self::Info) -> Self::Future {
        match (self, info) {
            (Self::Inner(inner), OutboundInfo::Inner(info)) => {
                let upgraded = OutboundUpgradeSend::upgrade_outbound(inner, socket, info);
                async move { upgraded.await.map(Dialed::Inner) }.boxed()
            }
            // `protocol_info` of `Inner` never lists the proof protocol, so a
            // negotiation cannot pair the two; the handler drops a stream whose
            // output and open info do not match.
            (Self::Proof | Self::Inner(_), OutboundInfo::Proof | OutboundInfo::Inner(_)) => {
                std::future::ready(Ok(Dialed::Proof(socket))).boxed()
            }
        }
    }
}
