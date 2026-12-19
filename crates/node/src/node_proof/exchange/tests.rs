// SPDX-License-Identifier: AGPL-3.0-only
//! The two ends of the exchange on an in-memory stream (ADR 0034 section 2.4):
//! the listener answers only a proof that verifies for the remote key, and
//! half-closes after its 9 bytes; the dialer sends first and checks the answer.

use std::{
    pin::Pin,
    task::{Context, Poll},
};

use libp2p::futures::io::Cursor;
use pigeon_crypto::node_pow::verify_node_proof;

use super::*;
use crate::{
    identity::proof::test_vectors::{FAST_153, FAST_252},
    node_proof::codec::READ_CAP,
};

/// What the peer sends is `incoming`; what this end writes is `outgoing`.
struct Duplex {
    incoming: Cursor<Vec<u8>>,
    outgoing: Vec<u8>,
    closed: bool,
}

impl Duplex {
    fn sending(bytes: &[u8]) -> Self {
        Self {
            incoming: Cursor::new(bytes.to_vec()),
            outgoing: Vec::new(),
            closed: false,
        }
    }
}

impl AsyncRead for Duplex {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.incoming).poll_read(cx, buf)
    }
}

impl AsyncWrite for Duplex {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        assert!(!self.closed, "written after the half-close");
        self.outgoing.extend_from_slice(buf);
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

/// This node's own proof: a floor proof of a key that is not the remote's.
fn own() -> NodeProof {
    verify_node_proof(
        &FAST_153.public,
        &FAST_153.floor_proof(),
        PowDifficulty::FLOOR,
    )
    .unwrap()
}

#[tokio::test]
async fn the_listener_answers_a_valid_proof_with_its_own_nine_bytes_and_half_closes() {
    let mut stream = Duplex::sending(&FAST_252.floor_proof());
    let outcome = answer(&mut stream, &FAST_252.public, PowDifficulty::FLOOR, own()).await;
    assert_eq!(outcome, Outcome::Verified);
    assert_eq!(stream.outgoing, FAST_153.floor_proof().to_vec());
    assert!(
        stream.closed,
        "the listener must half-close after its answer"
    );
}

#[tokio::test]
async fn the_listener_answers_nothing_to_a_proof_that_does_not_verify() {
    let below = FAST_252.below_floor_proof();
    let another_key = FAST_153.floor_proof();
    let mut unknown_version = FAST_252.floor_proof();
    unknown_version[0] = 0x02;
    let mut ten = FAST_252.floor_proof().to_vec();
    ten.push(0);
    let cases: [(&str, Vec<u8>, Refusal); 6] = [
        (
            "below the floor",
            below.to_vec(),
            Refusal::Proof(ProofRefusal::BelowDifficulty),
        ),
        (
            "another key",
            another_key.to_vec(),
            Refusal::Proof(ProofRefusal::BelowDifficulty),
        ),
        (
            "unknown version",
            unknown_version.to_vec(),
            Refusal::Proof(ProofRefusal::UnknownVersion),
        ),
        ("empty", Vec::new(), Refusal::Proof(ProofRefusal::Length)),
        (
            "eight bytes",
            FAST_252.floor_proof()[..8].to_vec(),
            Refusal::Proof(ProofRefusal::Length),
        ),
        ("ten bytes", ten, Refusal::Read(ReadRefusal::TooLong)),
    ];
    for (name, request, refusal) in cases {
        let mut stream = Duplex::sending(&request);
        let outcome = answer(&mut stream, &FAST_252.public, PowDifficulty::FLOOR, own()).await;
        assert_eq!(outcome, Outcome::Refused(refusal), "{name}");
        assert!(
            stream.outgoing.is_empty(),
            "{name}: the listener sent {:02x?}",
            stream.outgoing
        );
    }
}

#[tokio::test]
async fn the_listener_takes_at_most_the_read_cap_of_a_long_message() {
    let mut stream = Duplex::sending(&vec![0x01; 65_536]);
    let outcome = answer(&mut stream, &FAST_252.public, PowDifficulty::FLOOR, own()).await;
    assert_eq!(
        outcome,
        Outcome::Refused(Refusal::Read(ReadRefusal::TooLong))
    );
    assert_eq!(stream.incoming.position(), READ_CAP as u64);
}

#[tokio::test]
async fn the_dialer_sends_its_nine_bytes_half_closes_and_verifies_the_answer() {
    let mut stream = Duplex::sending(&FAST_252.floor_proof());
    let outcome = ask(&mut stream, &FAST_252.public, PowDifficulty::FLOOR, own()).await;
    assert_eq!(outcome, Outcome::Verified);
    assert_eq!(stream.outgoing, FAST_153.floor_proof().to_vec());
    assert!(
        stream.closed,
        "the dialer must half-close after its 9 bytes"
    );
}

#[tokio::test]
async fn the_dialer_refuses_an_answer_that_does_not_verify_for_the_remote_key() {
    let mut unknown_version = FAST_252.floor_proof();
    unknown_version[0] = 0x02;
    let cases: [(&str, Vec<u8>, Refusal); 4] = [
        (
            "no answer",
            Vec::new(),
            Refusal::Proof(ProofRefusal::Length),
        ),
        (
            "below the floor",
            FAST_252.below_floor_proof().to_vec(),
            Refusal::Proof(ProofRefusal::BelowDifficulty),
        ),
        (
            "another key",
            FAST_153.floor_proof().to_vec(),
            Refusal::Proof(ProofRefusal::BelowDifficulty),
        ),
        (
            "unknown version",
            unknown_version.to_vec(),
            Refusal::Proof(ProofRefusal::UnknownVersion),
        ),
    ];
    for (name, response, refusal) in cases {
        let mut stream = Duplex::sending(&response);
        let outcome = ask(&mut stream, &FAST_252.public, PowDifficulty::FLOOR, own()).await;
        assert_eq!(outcome, Outcome::Refused(refusal), "{name}");
        assert_eq!(
            stream.outgoing,
            FAST_153.floor_proof().to_vec(),
            "{name}: the dialer sends first"
        );
    }
}
