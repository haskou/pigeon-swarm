// SPDX-License-Identifier: AGPL-3.0-only
//! The other end of a hole punch, by hand: it speaks `/libp2p/dcutr` as a test says, with
//! any address in it, in any order and as often as it wants. The handshakes and the proof of
//! work are real, so the node under test takes it for a node.

use std::io;

use libp2p::{
    Multiaddr, PeerId,
    core::{Endpoint, muxing::SubstreamBox},
    futures::{AsyncReadExt as _, AsyncWriteExt as _},
};
use tokio::{sync::mpsc::UnboundedReceiver, time::timeout};

use super::{
    circuit::connect_as,
    proof_peer::{FastKey, PROOF_PROTOCOL, assert_answered, negotiate},
    punch_node::PATIENCE,
    raw_streams::{RawClient, line},
    relay_peer::{number, prefixed, read_line, read_message},
    routers::{Arrived, Network, Router},
};

/// The protocol of the exchange, written out.
pub const DCUTR: &str = "/libp2p/dcutr";

const CONNECT: u64 = 100;
const SYNC: u64 = 300;

/// The message that names `addresses`, behind its length.
fn connect(addresses: &[Multiaddr]) -> Vec<u8> {
    let named = addresses.iter().map(|one| prefixed(Some(2), &one.to_vec()));
    let fields: Vec<_> = std::iter::once(number(1, CONNECT)).chain(named).collect();
    prefixed(None, &fields.concat())
}

/// The addresses in the message `bytes`, which is one of a node.
fn addresses_in(mut bytes: &[u8]) -> Vec<Multiaddr> {
    let mut found = Vec::new();
    bytes = bytes.strip_prefix(number(1, CONNECT).as_slice()).unwrap();
    while let [tag, length, rest @ ..] = bytes {
        assert_eq!(*tag, 2 << 3 | 2, "only addresses follow the type");
        let (address, others) = rest.split_at((*length).into());
        found.push(address.to_vec().try_into().unwrap());
        bytes = others;
    }
    found
}

/// A peer in a [`Network`] that is no program of ours.
pub struct ByHand {
    pub key: &'static FastKey,
    pub address: Multiaddr,
    network: Network,
    arrives: UnboundedReceiver<Arrived>,
}

impl ByHand {
    /// The peer of `key`, which others see at `address` behind `router`.
    pub fn joins(network: &Network, key: &'static FastKey, address: &str, router: Router) -> Self {
        let address = address.parse().unwrap();
        Self {
            key,
            arrives: network.joins(key.peer_id(), &address, router),
            address,
            network: network.clone(),
        }
    }

    /// The next connection of a node to this peer, which takes it as `role`.
    pub async fn takes_as(&mut self, key: &FastKey, role: Endpoint) -> Option<End> {
        let arrived = timeout(PATIENCE, self.arrives.recv()).await.ok()??;
        End::over(arrived.stream, key, role).await
    }

    /// The connection of a node through the relay, with the proofs of both ends on it.
    pub async fn takes_circuit(&mut self) -> End {
        let taken = self.takes_as(self.key, Endpoint::Listener).await;
        let mut end = taken.expect("no connection of the node");
        end.answers_proof(self.key).await;
        end
    }

    /// A connection to `node` through the relay, with the proofs of both ends on it.
    pub async fn calls(&self, node: PeerId) -> End {
        let stream = self.network.circuit(self.key.peer_id(), node).await;
        let end = End::over(stream.unwrap(), self.key, Endpoint::Dialer).await;
        let end = end.expect("the node takes no connection");
        assert_answered(&end.client, self.key).await;
        end
    }

    /// A direct connection to the node at `address` as `role`, with no proof on it.
    pub async fn dials(&self, address: &Multiaddr, role: Endpoint) -> Option<End> {
        let stream = self.network.dial(&self.address, address).await.ok()?;
        End::over(stream, self.key, role).await
    }
}

/// This side of a connection to a node.
pub struct End {
    pub client: RawClient,
    streams: UnboundedReceiver<SubstreamBox>,
}

impl End {
    async fn over(stream: SubstreamBox, key: &FastKey, role: Endpoint) -> Option<Self> {
        let (client, streams) = connect_as(stream, key, role).await?;
        Some(Self { client, streams })
    }

    /// The next stream on which the node asks for `protocol`. It gets no other one.
    pub async fn takes(&mut self, protocol: &str) -> Option<SubstreamBox> {
        let taken = async {
            loop {
                let stream = self.streams.recv().await?;
                if let Ok(Some(stream)) = agree(stream, protocol).await {
                    return Some(stream);
                }
            }
        };
        timeout(PATIENCE, taken).await.ok()?
    }

    async fn answers_proof(&mut self, key: &FastKey) {
        let stream = self.takes(PROOF_PROTOCOL).await;
        let mut stream = stream.expect("the node sends no proof");
        let mut proof = Vec::new();
        stream.read_to_end(&mut proof).await.unwrap();
        stream.write_all(&key.floor_proof()).await.unwrap();
        stream.close().await.unwrap();
    }

    /// As the node that was asked: one whole exchange that names `addresses`. Returns what
    /// the other end names.
    pub async fn asks_to_punch(&self, addresses: &[Multiaddr]) -> io::Result<Vec<Multiaddr>> {
        let exchange = async {
            let mut stream = negotiate(self.client.open().await?, DCUTR).await?;
            stream.write_all(&connect(addresses)).await?;
            stream.flush().await?;
            let named = addresses_in(&read_message(&mut stream).await?);
            stream.write_all(&prefixed(None, &number(1, SYNC))).await?;
            stream.close().await?;
            // The other end drops the stream once it read all.
            let _ = stream.read_to_end(&mut Vec::new()).await;
            Ok(named)
        };
        timeout(PATIENCE, exchange).await?
    }

    /// As the node that asked: takes one exchange and names `addresses` in it. Returns what
    /// the other end names, `None` when it starts no exchange.
    pub async fn answers_punch(&mut self, addresses: &[Multiaddr]) -> Option<Vec<Multiaddr>> {
        let mut stream = self.takes(DCUTR).await?;
        self.answers_on(&mut stream, addresses).await
    }

    /// The rest of an exchange that the node opened on `stream`.
    pub async fn answers_on(
        &self,
        stream: &mut SubstreamBox,
        addresses: &[Multiaddr],
    ) -> Option<Vec<Multiaddr>> {
        let named = addresses_in(&read_message(stream).await.ok()?);
        stream.write_all(&connect(addresses)).await.ok()?;
        stream.flush().await.ok()?;
        let _ = timeout(PATIENCE, read_message(stream)).await;
        Some(named)
    }
}

/// Agrees to `protocol` on a stream that the node opened, and says no to another.
async fn agree(mut stream: SubstreamBox, protocol: &str) -> io::Result<Option<SubstreamBox>> {
    let header = read_line(&mut stream).await?;
    stream.write_all(&header).await?;
    let asked = read_line(&mut stream).await?;
    let agrees = asked == line(protocol);
    let answer = if agrees { asked } else { line("na") };
    stream.write_all(&answer).await?;
    stream.flush().await?;
    Ok(agrees.then_some(stream))
}
