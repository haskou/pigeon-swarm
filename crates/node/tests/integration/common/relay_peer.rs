// SPDX-License-Identifier: AGPL-3.0-only
//! A proven peer that speaks the circuit relay protocol by hand: it asks for a
//! reservation, asks for a circuit and answers one, and it sees each byte of a circuit.

use std::io;

use libp2p::{
    Multiaddr, PeerId,
    core::muxing::SubstreamBox,
    futures::{AsyncReadExt as _, AsyncWriteExt as _},
};
use tokio::sync::mpsc::UnboundedReceiver;

use super::{
    proof_peer::{FastKey, assert_answered},
    raw_streams::{RawClient, line},
};

/// The protocol that asks a relay, written out: a test does not take it from the library.
pub const HOP_PROTOCOL: &str = "/libp2p/circuit/relay/0.2.0/hop";
/// The protocol by which a relay asks the target of a circuit.
const STOP_PROTOCOL: &str = "/libp2p/circuit/relay/0.2.0/stop";

/// The statuses of the relay protocol that the tests meet.
pub const OK: u64 = 100;
pub const RESOURCE_LIMIT_EXCEEDED: u64 = 201;

const RESERVE: u64 = 0;
const CONNECT: u64 = 1;
const STOP_STATUS: u64 = 1;

/// `value` as protobuf writes it: seven bits in a byte, the low ones first.
fn varint(mut value: u64) -> Vec<u8> {
    let mut bytes = Vec::new();
    while value >= 0x80 {
        bytes.push(value.to_le_bytes()[0] | 0x80);
        value >>= 7;
    }
    bytes.push(value.to_le_bytes()[0]);
    bytes
}

/// A protobuf number in `field`.
pub(super) fn number(field: u8, value: u64) -> Vec<u8> {
    [vec![field << 3], varint(value)].concat()
}

/// The part of an answer that says for how long a circuit lives and how many bytes it
/// carries.
pub fn announced_limit(seconds: u64, bytes: u64) -> Vec<u8> {
    prefixed(Some(4), &[number(1, seconds), number(2, bytes)].concat())
}

/// A protobuf field of bytes, or a message behind its length.
pub(super) fn prefixed(tag: Option<u8>, value: &[u8]) -> Vec<u8> {
    let mut bytes: Vec<u8> = tag.map(|field| field << 3 | 2).into_iter().collect();
    bytes.extend(varint(value.len() as u64));
    bytes.extend_from_slice(value);
    bytes
}

async fn read_varint(stream: &mut SubstreamBox) -> io::Result<u64> {
    let mut value = 0;
    for shift in (0..64).step_by(7) {
        let mut byte = [0];
        stream.read_exact(&mut byte).await?;
        value |= u64::from(byte[0] & 0x7f) << shift;
        if byte[0] & 0x80 == 0 {
            break;
        }
    }
    Ok(value)
}

/// The next line of the protocol negotiation, with its length and its newline.
pub(super) async fn read_line(stream: &mut SubstreamBox) -> io::Result<Vec<u8>> {
    let mut read = vec![0; 1];
    stream.read_exact(&mut read).await?;
    read.resize(1 + usize::from(read[0]), 0);
    stream.read_exact(&mut read[1..]).await?;
    Ok(read)
}

/// The next message on the stream and not one byte beyond it.
pub(super) async fn read_message(stream: &mut SubstreamBox) -> io::Result<Vec<u8>> {
    let length = usize::try_from(read_varint(stream).await?).unwrap();
    let mut message = vec![0; length];
    stream.read_exact(&mut message).await?;
    Ok(message)
}

/// The status of an answer of the relay: field 5, which is its last one.
fn status_of(message: &[u8]) -> Option<u64> {
    const STATUS_TAG: u8 = 5 << 3;
    match *message {
        [.., STATUS_TAG, low, high] if low & 0x80 != 0 => {
            Some(u64::from(low & 0x7f) | u64::from(high) << 7)
        }
        [.., STATUS_TAG, status] => Some(status.into()),
        _ => None,
    }
}

/// A peer on a node-class connection to a relay.
pub struct RelayPeer {
    /// The connection.
    pub client: RawClient,
    /// The identity of the peer.
    pub id: PeerId,
    streams: UnboundedReceiver<SubstreamBox>,
}

impl RelayPeer {
    /// Connects to `relay` with `key` and proves it.
    pub async fn connect(relay: &Multiaddr, key: &FastKey) -> Self {
        let keypair = key.keypair();
        let (client, streams) = RawClient::connect_tcp_taking(relay, &keypair).await;
        assert_answered(&client, key).await;
        Self {
            client,
            id: keypair.public().to_peer_id(),
            streams,
        }
    }

    /// Sends `message` to the relay and returns the status, the answer and the stream. An
    /// error is a relay that does not speak the protocol.
    async fn ask(&self, message: &[Vec<u8>]) -> io::Result<(u64, Vec<u8>, SubstreamBox)> {
        let mut stream = self.client.open().await?;
        let proposal = [line("/multistream/1.0.0"), line(HOP_PROTOCOL)];
        stream.write_all(&proposal.concat()).await?;
        stream.flush().await?;
        for expected in &proposal {
            if read_line(&mut stream).await? != *expected {
                return Err(io::ErrorKind::Unsupported.into());
            }
        }
        stream.write_all(&prefixed(None, &message.concat())).await?;
        stream.flush().await?;
        let answer = read_message(&mut stream).await?;
        let status = status_of(&answer).ok_or(io::ErrorKind::InvalidData)?;
        Ok((status, answer, stream))
    }

    /// Asks for a reservation and returns the status of the answer.
    pub async fn reserve(&self) -> io::Result<u64> {
        Ok(self.ask_for_a_place().await?.0)
    }

    /// Asks for a reservation: the status, and the whole answer.
    pub async fn ask_for_a_place(&self) -> io::Result<(u64, Vec<u8>)> {
        let (status, answer, _) = self.ask(&[number(1, RESERVE)]).await?;
        Ok((status, answer))
    }

    /// Asks for a circuit to `target`: the status, and the stream of a granted circuit.
    pub async fn call(&self, target: PeerId) -> io::Result<(u64, SubstreamBox)> {
        let peer = prefixed(Some(1), &target.to_bytes());
        let (status, _, stream) = self
            .ask(&[number(1, CONNECT), prefixed(Some(2), &peer)])
            .await?;
        Ok((status, stream))
    }

    /// Accepts the next circuit and returns its stream. Every other stream of the relay
    /// ends unanswered.
    pub async fn accept(&mut self) -> io::Result<SubstreamBox> {
        loop {
            let ended = io::ErrorKind::ConnectionAborted;
            let mut stream = self.streams.recv().await.ok_or(ended)?;
            let header = line("/multistream/1.0.0");
            let wanted = line(STOP_PROTOCOL);
            read_line(&mut stream).await?;
            stream.write_all(&header).await?;
            stream.flush().await?;
            if read_line(&mut stream).await? != wanted {
                continue;
            }
            stream.write_all(&wanted).await?;
            stream.flush().await?;
            read_message(&mut stream).await?;
            let answer = [number(1, STOP_STATUS), number(4, OK)].concat();
            stream.write_all(&prefixed(None, &answer)).await?;
            stream.flush().await?;
            return Ok(stream);
        }
    }

    /// Opens a circuit to `target` and returns its two ends, this one first.
    pub async fn circuit_to(&self, target: &mut Self) -> io::Result<(SubstreamBox, SubstreamBox)> {
        let id = target.id;
        let ((status, near), far) = tokio::try_join!(self.call(id), target.accept())?;
        assert_eq!(status, OK, "the circuit was refused");
        Ok((near, far))
    }
}
