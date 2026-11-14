// SPDX-License-Identifier: AGPL-3.0-only
//! The read budget of the node codec and the reserve an answer holds (PS-596,
//! holder SL-HOLD-PS596 H1; card criteria 1 and 7): a request over the budget is
//! refused after its first byte and before any body byte, and the budget is
//! whole again after every way a request or an answer can end. Nothing here
//! waits for time: a stream that stalls is a reader that never becomes ready,
//! and a timeout is the drop of the future the library drops.

use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};

use libp2p::futures::{AsyncRead, AsyncWrite, FutureExt as _, io::Cursor};
use pigeon_proto::{
    mailbox::MailboxId,
    mailbox_v1::{
        ErrorCode, Get, Put, WriteProof,
        limits::{MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES},
    },
};
use request_response::Codec as _;

use super::*;

fn put() -> Request {
    Request::Put(Put {
        mailbox_id: MailboxId::new([3; 32]),
        blob: vec![0xA5; 2048],
        replica: false,
        proof: WriteProof {
            timestamp_ms: 1_700_000_000_000,
            signature: [9; 64],
        },
    })
}

fn codec_of(budget: &Arc<ByteBudget>) -> MailboxV1Codec {
    MailboxV1Codec::new(Arc::clone(budget))
}

fn cap() -> u64 {
    MAX_REQUEST_BYTES as u64
}

/// A reader that gives the bytes it was made with, then fails like a reset
/// stream.
struct ThenReset(Cursor<Vec<u8>>);

impl AsyncRead for ThenReset {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        match Pin::new(&mut self.0).poll_read(cx, buf) {
            Poll::Ready(Ok(0)) => Poll::Ready(Err(io::ErrorKind::ConnectionReset.into())),
            other => other,
        }
    }
}

/// A reader that gives the bytes it was made with, then never becomes ready:
/// a peer that stops sending.
struct ThenStall(Cursor<Vec<u8>>);

impl AsyncRead for ThenStall {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        match Pin::new(&mut self.0).poll_read(cx, buf) {
            Poll::Ready(Ok(0)) => Poll::Pending,
            other => other,
        }
    }
}

/// A writer that never becomes ready: a peer that does not read its answer.
struct StalledWriter;

impl AsyncWrite for StalledWriter {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
        Poll::Pending
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Pending
    }

    fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}

#[test]
fn an_overflowing_or_zero_acquire_is_refused() {
    let budget = ByteBudget::new(10);
    assert!(
        budget.try_acquire(0).is_none(),
        "0 bytes is a bug, not free"
    );
    assert!(budget.try_acquire(11).is_none());
    let held = budget.try_acquire(10).unwrap();
    assert!(budget.try_acquire(1).is_none());
    // A sum that would wrap past the counter is refused, never wrapped.
    let huge = ByteBudget::new(u64::MAX);
    let first = huge.try_acquire(usize::MAX).unwrap();
    assert!(huge.try_acquire(usize::MAX).is_none());
    assert!(huge.try_acquire(1).is_none());
    assert_eq!(huge.free(), u64::MAX - first.bytes());
    drop(first);
    assert_eq!(huge.free(), u64::MAX);
    drop(held);
    assert_eq!(budget.free(), 10);
    // A budget of nothing grants nothing.
    assert!(ByteBudget::new(0).try_acquire(1).is_none());
}

#[test]
fn a_reserve_debug_names_its_bytes_and_nothing_else() {
    let budget = ByteBudget::new(10);
    let reserve = budget.try_acquire(7).unwrap();
    assert_eq!(format!("{reserve:?}"), "Reserve { bytes: 7, .. }");
}

#[tokio::test]
async fn a_put_over_budget_is_refused_without_reading_a_body_byte() {
    let budget = ByteBudget::new(cap() - 1);
    let mut bytes = put().encode().unwrap();
    bytes.resize(MAX_REQUEST_BYTES, 0);
    let mut wire = Cursor::new(bytes);
    let read = codec_of(&budget)
        .read_request(&protocol(), &mut wire)
        .await
        .unwrap();
    assert!(matches!(read, NodeRequest::OverBudget), "{read:?}");
    // The first byte, which names the cap, and nothing after it.
    assert_eq!(wire.position(), 1);
    assert_eq!(budget.free(), cap() - 1, "nothing stays reserved");
}

#[tokio::test]
async fn the_read_reserve_is_held_until_the_node_drops_the_request() {
    let budget = ByteBudget::new(cap());
    let bytes = put().encode().unwrap();
    let mut codec = codec_of(&budget);
    let read = codec
        .read_request(&protocol(), &mut Cursor::new(bytes.clone()))
        .await
        .unwrap();
    let NodeRequest::Wire {
        wire: WireRequest::Request(request),
        reserve: Some(reserve),
    } = read
    else {
        panic!("a Put that fits is a held request: {read:?}");
    };
    assert_eq!(request, put());
    assert_eq!(reserve.bytes(), cap(), "the cap of the kind, not its size");
    // The request is out of the codec and the budget is still held.
    assert_eq!(budget.free(), 0);
    let second = codec
        .read_request(&protocol(), &mut Cursor::new(bytes.clone()))
        .await
        .unwrap();
    assert!(matches!(second, NodeRequest::OverBudget), "{second:?}");
    drop(reserve);
    assert_eq!(budget.free(), cap());
    let third = codec
        .read_request(&protocol(), &mut Cursor::new(bytes))
        .await
        .unwrap();
    assert!(matches!(third, NodeRequest::Wire { .. }), "{third:?}");
}

#[tokio::test]
async fn the_budget_is_whole_after_an_answer_a_refusal_a_reset_and_a_timeout() {
    let budget = ByteBudget::new(cap());
    let mut codec = codec_of(&budget);
    let bytes = put().encode().unwrap();

    // An answer: the node serves the request and drops it.
    let read = codec
        .read_request(&protocol(), &mut Cursor::new(bytes.clone()))
        .await
        .unwrap();
    assert_eq!(budget.free(), 0);
    drop(read);
    assert_eq!(budget.free(), cap(), "after an answer");

    // A refusal: the bytes are not a canonical request, nothing is held.
    let read = codec
        .read_request(&protocol(), &mut Cursor::new(vec![0xFF; 3]))
        .await
        .unwrap();
    assert!(matches!(
        read,
        NodeRequest::Wire {
            wire: WireRequest::Refused(_),
            reserve: None
        }
    ));
    assert_eq!(budget.free(), cap(), "after a refusal");

    // A reset: the stream fails after the first byte, while the reserve is held.
    let error = codec
        .read_request(
            &protocol(),
            &mut ThenReset(Cursor::new(bytes[..10].to_vec())),
        )
        .await
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
    assert_eq!(budget.free(), cap(), "after a reset");

    // A timeout: the library drops the future of a stream that stopped sending.
    let mut stalled = ThenStall(Cursor::new(bytes[..10].to_vec()));
    let name = protocol();
    let mut read = Box::pin(codec.read_request(&name, &mut stalled));
    assert!(
        read.as_mut().now_or_never().is_none(),
        "the read is stalled"
    );
    assert_eq!(budget.free(), 0, "the stalled read holds its reserve");
    drop(read);
    assert_eq!(budget.free(), cap(), "after a timeout");
}

#[tokio::test]
async fn an_answer_holds_its_reserve_until_the_write_ends_or_the_future_is_dropped() {
    let budget = ByteBudget::new(MAX_RESPONSE_BYTES as u64);
    let mut codec = codec_of(&budget);
    let answer = || {
        Answer::held(
            Response::Error(ErrorCode::Denied),
            budget.try_acquire(MAX_RESPONSE_BYTES).unwrap(),
        )
    };

    // The write ends: the hold goes with it, and not before.
    let mut wire = Cursor::new(Vec::new());
    let name = protocol();
    let write = codec.write_response(&name, &mut wire, answer());
    assert_eq!(budget.free(), 0, "held while the write has not run");
    write.await.unwrap();
    assert_eq!(budget.free(), MAX_RESPONSE_BYTES as u64, "after the write");

    // The peer does not read: the write is pending, the hold stays; the library
    // drops the future when the stream times out, and the hold goes.
    let mut stalled = StalledWriter;
    let mut write = Box::pin(codec.write_response(&name, &mut stalled, answer()));
    assert!(write.as_mut().now_or_never().is_none(), "the write stalled");
    assert_eq!(budget.free(), 0, "a stalled reader keeps the reserve");
    drop(write);
    assert_eq!(budget.free(), MAX_RESPONSE_BYTES as u64, "after a timeout");
}

#[tokio::test]
async fn a_tight_kind_reserves_its_own_cap() {
    for (tag, tight) in caps::TIGHT_REQUEST_CAPS {
        let stream = || {
            let mut bytes = vec![0_u8; 64];
            bytes[0] = tag;
            Cursor::new(bytes)
        };
        // One byte under the cap of the kind: over the budget. The overall cap
        // would also be over it, so this alone does not tell them apart:
        let tight_u64 = tight as u64;
        let under = ByteBudget::new(tight_u64 - 1);
        let read = codec_of(&under)
            .read_request(&protocol(), &mut stream())
            .await
            .unwrap();
        assert!(matches!(read, NodeRequest::OverBudget), "{tag:#04x}");
        // Exactly the cap of the kind: it fits, so the reserve is not the
        // overall cap of the `Put` messages.
        let exact = ByteBudget::new(tight_u64);
        let read = codec_of(&exact)
            .read_request(&protocol(), &mut stream())
            .await
            .unwrap();
        assert!(
            matches!(read, NodeRequest::Wire { .. }),
            "{tag:#04x} must reserve its own cap, not {MAX_REQUEST_BYTES}"
        );
        assert_eq!(exact.free(), tight_u64, "the junk was refused and released");
    }
}

#[tokio::test]
async fn an_empty_stream_reserves_nothing() {
    let budget = ByteBudget::new(cap());
    let read = codec_of(&budget)
        .read_request(&protocol(), &mut Cursor::new(Vec::new()))
        .await
        .unwrap();
    assert!(matches!(
        read,
        NodeRequest::Wire {
            wire: WireRequest::Refused(_),
            reserve: None
        }
    ));
    assert_eq!(budget.free(), cap());
}

#[tokio::test]
async fn a_get_that_fits_is_read_and_decoded_like_before() {
    // The budget changes who may read, not what is read.
    let budget = ByteBudget::new(cap());
    let request = Request::Get(Get {
        mailbox_id: MailboxId::new([4; 32]),
        auth_proof: [7; 64],
        challenge_nonce: pigeon_proto::challenge::ChallengeNonce::new([5; 32]),
    });
    let read = codec_of(&budget)
        .read_request(&protocol(), &mut Cursor::new(request.encode().unwrap()))
        .await
        .unwrap();
    let NodeRequest::Wire { wire, reserve } = read else {
        panic!("over budget");
    };
    assert_eq!(wire, WireRequest::Request(request));
    assert!(reserve.is_some());
}

#[test]
fn an_inline_answer_holds_nothing_and_a_received_one_neither() {
    let inline = Answer::inline(ErrorCode::Internal);
    assert_eq!(inline.response(), &Response::Error(ErrorCode::Internal));
    assert!(format!("{inline:?}").contains("held: false"));
    let held = Answer::held(Response::Error(ErrorCode::Denied), ());
    assert!(format!("{held:?}").contains("held: true"));
}
