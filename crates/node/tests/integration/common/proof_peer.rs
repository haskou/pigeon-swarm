// SPDX-License-Identifier: AGPL-3.0-only
//! Test peers of the proof exchange (ADR 0034 section 2.4): the fast keys
//! whose floor proofs were ground outside the crate (the file
//! `identity/proof/test_vectors.rs` of the unit tests, included here) and the
//! multistream dialer side of `/pigeon/node-proof/1`.

use std::{io, time::Duration};

use libp2p::{
    Multiaddr,
    core::muxing::SubstreamBox,
    futures::{AsyncReadExt as _, AsyncWriteExt as _},
    identity::Keypair,
};

use super::raw_streams::{RawClient, line};

/// The protocol id of the exchange, written out: a test does not take it from
/// the code under test.
pub const PROOF_PROTOCOL: &str = "/pigeon/node-proof/1";

// The fast keys of the unit tests, included so that the crate holds one copy.
// Not every item is used by this binary.
#[path = "../../../src/identity/proof/test_vectors.rs"]
#[expect(dead_code, reason = "the unit tests use items that these tests do not")]
mod vectors;
pub(crate) use vectors::{FAST_34, FAST_77, FAST_153, FAST_252, FastKey};

/// The two transports every exchange test runs on.
#[derive(Debug, Clone, Copy)]
pub enum Wire {
    Tcp,
    Quic,
}

/// Connects to `addr` (TCP or QUIC per `wire`) as `key`.
pub async fn connect(wire: Wire, addr: &Multiaddr, key: &Keypair) -> RawClient {
    match wire {
        Wire::Tcp => RawClient::connect_tcp_as(addr, key).await,
        Wire::Quic => RawClient::connect_quic_as(addr, key).await,
    }
}

/// Negotiates `protocol` as the dialer on `stream` and waits for the
/// listener's agreement. `Err` is a refusal (`na`) or a stream that ended.
pub async fn negotiate(mut stream: SubstreamBox, protocol: &str) -> io::Result<SubstreamBox> {
    let mut sent = line("/multistream/1.0.0");
    sent.extend(line(protocol));
    stream.write_all(&sent).await?;
    stream.flush().await?;
    let mut said = vec![0_u8; sent.len()];
    stream.read_exact(&mut said).await?;
    if said == sent {
        Ok(stream)
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "protocol refused",
        ))
    }
}

/// Writes `message` on a negotiated proof stream, half-closes when `close`,
/// and reads what the node answers until the end of the stream, at most
/// `within`. `Ok(bytes)` holds what arrived before the end.
pub async fn exchange(
    mut stream: SubstreamBox,
    message: &[u8],
    close: bool,
    within: Duration,
) -> io::Result<Vec<u8>> {
    stream.write_all(message).await?;
    if close {
        stream.close().await?;
    } else {
        stream.flush().await?;
    }
    let mut answer = Vec::new();
    match tokio::time::timeout(within, stream.read_to_end(&mut answer)).await {
        // A reset after nothing is a refusal: report what arrived.
        Ok(Ok(_) | Err(_)) => Ok(answer),
        Err(_) => Err(io::Error::from(io::ErrorKind::TimedOut)),
    }
}

/// Opens the proof stream and sends `message` (closing after it).
pub async fn send_proof(client: &RawClient, message: &[u8]) -> io::Result<Vec<u8>> {
    let stream = negotiate(client.open().await?, PROOF_PROTOCOL).await?;
    exchange(stream, message, true, Duration::from_secs(5)).await
}

/// Sends `key`'s floor proof on a new proof stream of `client` and asserts that
/// the node answered 9 bytes and ended its stream (a node-class connection).
pub async fn assert_answered(client: &RawClient, key: &FastKey) -> Vec<u8> {
    let answer = send_proof(client, &key.floor_proof()).await;
    assert!(
        answer.as_ref().is_ok_and(|bytes| bytes.len() == 9),
        "the node did not answer a floor proof with 9 bytes and the end of its stream: {answer:?}"
    );
    answer.unwrap_or_default()
}
