// SPDX-License-Identifier: AGPL-3.0-only
//! Tests of the reader and writer of `/pigeon/node-proof/1` (ADR 0034 section
//! 2.4 item 1, section 4.6 "Exact proof length"): the read cap, that the key of
//! the connection reaches the verifier, and the write that half-closes. The
//! verifier's own cases are those of `pigeon_crypto::node_pow`.

use std::{
    pin::Pin,
    task::{Context, Poll},
};

use libp2p::futures::io::Cursor;
use pigeon_crypto::node_pow::{PowDifficulty, ProofRefusal};

use super::*;
use crate::identity::proof::test_vectors::{FAST_153, FAST_252};

#[test]
fn the_protocol_id_and_the_cap_are_the_adr_values() {
    assert_eq!(PROTOCOL.as_ref(), "/pigeon/node-proof/1");
    assert_eq!(READ_CAP, 10);
}

#[tokio::test]
async fn nine_bytes_and_the_end_of_the_stream_are_one_message() {
    let proof = FAST_252.floor_proof();
    let mut stream = Cursor::new(proof.to_vec());
    let message = read_message(&mut stream).await.unwrap();
    assert_eq!(message.as_slice(), proof.as_slice());
}

#[tokio::test]
async fn the_reader_stops_at_ten_bytes_of_a_long_stream() {
    let mut stream = Cursor::new(vec![0x01_u8; 65_536]);
    assert_eq!(
        read_message(&mut stream).await.err(),
        Some(ReadRefusal::TooLong)
    );
    assert_eq!(stream.position(), 10, "the reader took more than the cap");
}

#[tokio::test]
async fn exactly_ten_bytes_are_too_long() {
    let mut stream = Cursor::new(vec![0x01_u8; 10]);
    assert_eq!(
        read_message(&mut stream).await.err(),
        Some(ReadRefusal::TooLong)
    );
}

#[tokio::test]
async fn a_floor_proof_is_judged_valid_for_its_key_and_refused_for_another() {
    let mut stream = Cursor::new(FAST_252.floor_proof().to_vec());
    let message = read_message(&mut stream).await.unwrap();
    assert_eq!(
        judge(&message, &FAST_252.public, PowDifficulty::FLOOR).map(NodeProof::to_bytes),
        Ok(FAST_252.floor_proof())
    );
    assert_eq!(
        judge(&message, &FAST_153.public, PowDifficulty::FLOOR),
        Err(ProofRefusal::BelowDifficulty)
    );
}

/// A sink that keeps what is written and whether it was closed.
#[derive(Default)]
struct Sink {
    written: Vec<u8>,
    closed: bool,
}

impl AsyncWrite for Sink {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        assert!(!self.closed, "written after the close");
        self.written.extend_from_slice(buf);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_close(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.closed = true;
        Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn the_writer_writes_the_nine_bytes_and_half_closes() {
    let verdict = pigeon_crypto::node_pow::verify_node_proof(
        &FAST_252.public,
        &FAST_252.floor_proof(),
        PowDifficulty::FLOOR,
    );
    assert!(verdict.is_ok(), "the floor proof of FAST_252 must verify");
    let proof = verdict.unwrap();
    let mut sink = Sink::default();
    write_message(&mut sink, proof).await.unwrap();
    assert_eq!(sink.written, FAST_252.floor_proof().to_vec());
    assert!(sink.closed, "the writer must half-close after its 9 bytes");
    // The write side is closed: nothing more may follow.
    assert!(sink.close().await.is_ok());
}
