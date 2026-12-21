// SPDX-License-Identifier: AGPL-3.0-only
//! What the adapter says about a notify stream that did not come up, and the refusals of the
//! stream it holds, on a scripted byte stream and the paused clock: a status or a frame outside
//! the protocol, a node that stays silent. The real stream, the subscribe and the notices are
//! proved against the real node (`tests/node_wire/notify.rs`).

use std::{
    collections::VecDeque,
    future::ready,
    io,
    pin::{Pin, pin},
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::Duration,
};

use libp2p::futures::{AsyncRead, AsyncWrite};
use pigeon_crypto::clock::timeout;
use pigeon_net::notify::OpenFailure;
use pigeon_platform::timer::TokioTimer;
use pigeon_proto::{
    challenge::CHALLENGE_NONCE_BYTES,
    mailbox_v1::notify::{ClientExchange, MailboxNotifySubscribe, NotifyKind, NotifySubscribe},
};
use pigeon_sdk::{error::TransportError, port::NotifyError};
use tokio::sync::mpsc;

use super::{Wire, handshake, hold, unopened};

/// A stream that serves the bytes it was given and then nothing, never closing; the bytes the
/// client writes are kept where the test can read them after the stream is gone.
#[derive(Debug)]
struct Scripted {
    incoming: VecDeque<u8>,
    written: Arc<Mutex<Vec<u8>>>,
}

impl Scripted {
    fn new(incoming: &[u8]) -> (Self, Arc<Mutex<Vec<u8>>>) {
        let written = Arc::new(Mutex::new(Vec::new()));
        let stream = Self {
            incoming: incoming.iter().copied().collect(),
            written: Arc::clone(&written),
        };
        (stream, written)
    }
}

impl AsyncRead for Scripted {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        // A silent node: pending, and no waker, because only a timer ends the wait.
        if self.incoming.is_empty() {
            return Poll::Pending;
        }
        let count = buf.len().min(self.incoming.len());
        for slot in &mut buf[..count] {
            *slot = self.incoming.pop_front().unwrap_or_default();
        }
        Poll::Ready(Ok(count))
    }
}

impl AsyncWrite for Scripted {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.written.lock().unwrap().extend_from_slice(buf);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl Wire for Scripted {
    type Io = Self;

    fn io(&mut self) -> &mut Self {
        self
    }
}

/// One second short of the 30 s of a subscribe.
const JUST_BEFORE_THE_LIMIT: Duration = Duration::from_secs(29);
const NODE: &[u8] = b"the peer id of the node";

/// The bytes of a node that wrote its nonce and then `status`.
fn nonce_and(status: &[u8]) -> Vec<u8> {
    let mut bytes = vec![7_u8; CHALLENGE_NONCE_BYTES];
    bytes.extend_from_slice(status);
    bytes
}

/// A subscribe of the right length; the scripted node checks no proof.
fn a_subscribe() -> NotifySubscribe {
    NotifySubscribe::Mailbox(MailboxNotifySubscribe::from_array(&[0_u8; 96]))
}

/// The exchange of a stream that was accepted and answered: frames come next.
fn accepted_exchange() -> ClientExchange {
    let mut exchange = ClientExchange::new();
    exchange.read_status(0).unwrap();
    exchange.write_alive().unwrap();
    exchange
}

async fn subscribed(incoming: &[u8]) -> (Result<(), NotifyError>, Vec<u8>) {
    let (stream, written) = Scripted::new(incoming);
    let outcome = handshake(ready(Ok(stream)), NotifyKind::Mailbox, NODE, |_, _| {
        Ok(a_subscribe())
    })
    .await
    .map(|_| ());
    let written = written.lock().unwrap().clone();
    (outcome, written)
}

#[test]
fn a_peer_without_the_protocol_is_unsupported_and_that_is_the_only_unsupported() {
    assert_eq!(unopened(OpenFailure::Unsupported), NotifyError::Unsupported);
    for failure in [
        OpenFailure::ConnectionFull,
        OpenFailure::TimedOut,
        OpenFailure::Failed,
    ] {
        assert_ne!(unopened(failure), NotifyError::Unsupported, "{failure:?}");
    }
}

#[test]
fn a_stream_that_timed_out_is_a_timeout_and_the_other_failures_are_request_errors() {
    assert_eq!(
        unopened(OpenFailure::TimedOut),
        NotifyError::Failed(TransportError::TimedOut)
    );
    for failure in [OpenFailure::ConnectionFull, OpenFailure::Failed] {
        assert!(
            matches!(
                unopened(failure),
                NotifyError::Failed(TransportError::Request(_))
            ),
            "{failure:?}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn an_accepted_status_writes_the_subscribe_and_the_answer_and_is_up() {
    let (outcome, written) = subscribed(&nonce_and(&[0])).await;

    assert!(outcome.is_ok());
    let mut expected = vec![0_u8; 96];
    expected.push(0);
    assert_eq!(
        written, expected,
        "the subscribe, then the answer to the status"
    );
}

#[tokio::test(start_paused = true)]
async fn a_denied_or_full_status_is_its_own_error_and_a_status_outside_the_protocol_fails() {
    assert_eq!(
        subscribed(&nonce_and(&[1])).await.0,
        Err(NotifyError::Denied)
    );
    assert_eq!(
        subscribed(&nonce_and(&[2])).await.0,
        Err(NotifyError::NoCapacity)
    );
    for byte in [3_u8, 5, 0xff] {
        let (outcome, written) = subscribed(&nonce_and(&[byte])).await;
        assert!(
            matches!(
                outcome,
                Err(NotifyError::Failed(TransportError::Request(_)))
            ),
            "{byte:#x}: {outcome:?}"
        );
        assert_eq!(
            written.len(),
            96,
            "{byte:#x}: no answer follows a status outside the protocol"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn a_node_that_sends_no_nonce_or_no_status_in_30_seconds_is_a_timeout_and_not_before() {
    for incoming in [Vec::new(), nonce_and(&[])] {
        let (stream, _written) = Scripted::new(&incoming);
        let mut attempt = pin!(handshake(
            ready(Ok(stream)),
            NotifyKind::Mailbox,
            NODE,
            |_, _| Ok(a_subscribe())
        ));

        let early = timeout(&TokioTimer, JUST_BEFORE_THE_LIMIT, &mut attempt).await;
        let late = timeout(&TokioTimer, Duration::from_secs(2), &mut attempt).await;

        assert!(early.is_err(), "still waiting at 29 s");
        assert!(
            matches!(late, Ok(Err(NotifyError::Failed(TransportError::TimedOut)))),
            "{late:?}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn a_frame_outside_the_protocol_ends_the_stream_and_a_notice_before_it_is_reported() {
    let (stream, written) = Scripted::new(&[1, 0, 7]);
    let (notices, mut receiver) = mpsc::channel(1);

    tokio::spawn(hold(stream, accepted_exchange(), notices));

    assert_eq!(receiver.recv().await, Some(()), "the notice is reported");
    assert_eq!(receiver.recv().await, None, "the byte 0x07 ends the stream");
    assert_eq!(
        *written.lock().unwrap(),
        vec![0, 0],
        "each frame inside the protocol is answered, the one outside is not"
    );
}

#[tokio::test(start_paused = true)]
async fn a_stream_with_no_frame_for_60_seconds_ends_and_not_before() {
    let (stream, _written) = Scripted::new(&[]);
    let (notices, mut receiver) = mpsc::channel(1);
    tokio::spawn(hold(stream, accepted_exchange(), notices));

    let early = timeout(&TokioTimer, Duration::from_secs(59), receiver.recv()).await;
    let late = timeout(&TokioTimer, Duration::from_secs(2), receiver.recv()).await;

    assert!(early.is_err(), "still held at 59 s");
    assert_eq!(late, Ok(None), "dropped by 61 s");
}
