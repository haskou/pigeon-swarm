// SPDX-License-Identifier: AGPL-3.0-only
//! The order of rule 3 item 3 inside one stream: a registration that is
//! rotated after the proof was verified and before the place was taken ends in
//! the denied status, as at the verify. And the moment of a refused status on a
//! connection that named a network (ADR 0038 section 2.3).

use std::{
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::{Duration, Instant},
};

use libp2p::{
    PeerId,
    futures::{
        AsyncRead, AsyncReadExt as _, AsyncWrite,
        io::{Cursor, sink},
    },
};
use pigeon_crypto::{
    mailbox_key::MailboxKey, mailbox_notify_proof::MailboxNotifySubscribe,
    mailbox_registration::MailboxRegistration, mailbox_write_key::MailboxWriteKey,
};
use pigeon_net::notify::{FrameLimits, NodeFrames};
use pigeon_proto::{
    challenge::ChallengeNonce,
    mailbox_id::MailboxId,
    mailbox_v1::notify::{NotifyKind, NotifySubscribe, SubscribeStatus},
};

use super::Exchange;
use crate::networks::{Floor, STEPS};
use crate::{
    config::NotifyLimits,
    connection_gate::{SourceKeys, SourcePrefix},
    nonce_source::tests::{SwitchableSource, test_source},
    notify::{NotifyHub, NotifyServing, SubscribeAuth},
    registry::{
        Admission, MailboxRegistry, MemoryMailboxRegistry, RegisterOutcome, StoredFloor,
        tests::open,
    },
    store::StoreError,
};

const NONCE: ChallengeNonce = ChallengeNonce::new([3; 32]);

/// The client half of a stream that sends nothing more.
struct Silent;

impl AsyncRead for Silent {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut [u8],
    ) -> Poll<std::io::Result<usize>> {
        Poll::Pending
    }
}

/// A registry with an event of the test after each read of a registration.
struct EventfulRegistry<E> {
    inner: MemoryMailboxRegistry,
    after_read: E,
}

impl<E: Fn(&MemoryMailboxRegistry) + Send + Sync> MailboxRegistry for EventfulRegistry<E> {
    fn register(
        &self,
        record: &MailboxRegistration,
        admission: Admission,
    ) -> Result<RegisterOutcome, StoreError> {
        self.inner.register(record, admission)
    }

    fn registration(
        &self,
        mailbox_id: &MailboxId,
    ) -> Result<Option<MailboxRegistration>, StoreError> {
        let read = self.inner.registration(mailbox_id)?;
        (self.after_read)(&self.inner);
        Ok(read)
    }

    fn remove(&self, mailbox_id: &MailboxId) -> Result<bool, StoreError> {
        self.inner.remove(mailbox_id)
    }

    fn floor(&self, mailbox_id: &MailboxId) -> Result<StoredFloor, StoreError> {
        self.inner.floor(mailbox_id)
    }

    fn mailbox_count(&self) -> Result<u64, StoreError> {
        self.inner.mailbox_count()
    }
}

/// The status, and whether a place was taken, for one stream of a registered
/// mailbox whose registry rotates it after the verify (`rotate`) or not.
async fn status_of(rotate: bool) -> (SubscribeStatus, bool) {
    let key = MailboxKey::generate_for_tests().unwrap();
    let write_key = MailboxWriteKey::generate_for_tests()
        .unwrap()
        .public_key()
        .unwrap();
    let first = MailboxRegistration::sign(&key, 1, &write_key).unwrap();
    let second = MailboxRegistration::sign(&key, 2, &write_key).unwrap();
    let node = PeerId::random();
    let after_verify = if rotate { second } else { first };
    let registry = EventfulRegistry {
        inner: MemoryMailboxRegistry::new(),
        // From the second read on it is a repeat and changes nothing.
        after_read: move |inner: &MemoryMailboxRegistry| {
            inner.register(&after_verify, open(4)).unwrap();
        },
    };
    registry.inner.register(&first, open(4)).unwrap();
    let auth = SubscribeAuth::new(&node, Arc::new(registry), None).unwrap();
    let hub = NotifyHub::new(NotifyLimits::new(Some(4), 8, 8).unwrap());
    let serving = NotifyServing::new(hub, Arc::new(auth), test_source(), Duration::from_secs(5));
    let signed = MailboxNotifySubscribe::sign(&key, &node.to_bytes(), &NONCE).unwrap();
    let mut exchange = Exchange {
        serving,
        kind: NotifyKind::Mailbox,
        source: SourceKeys::single_level(SourcePrefix::V4(1)),
        floor: None,
        reader: Silent,
        writer: sink(),
    };
    let mut frames = NodeFrames::new(FrameLimits::protocol(), Instant::now());
    let (status, admitted) = exchange
        .decide(
            &mut frames,
            NotifySubscribe::Mailbox(signed.to_wire()),
            NONCE,
        )
        .await
        .unwrap();
    (status, admitted.is_some())
}

#[tokio::test]
async fn a_registration_rotated_after_the_verify_is_denied_with_no_place() {
    assert_eq!(status_of(true).await, (SubscribeStatus::Denied, false));
}

#[tokio::test]
async fn an_unchanged_registration_is_accepted_with_its_place() {
    assert_eq!(status_of(false).await, (SubscribeStatus::Accepted, true));
}

/// A stream whose nonce draw fails ends before the node writes a byte: no
/// nonce, no status and no place in the hub. The client has a subscribe ready
/// that is signed over the all-zero nonce, the bytes a stream would get if it
/// went on with the unfilled buffer, so a node that served on would accept it.
#[tokio::test]
async fn a_failing_nonce_source_ends_the_stream_before_any_byte_and_takes_no_place() {
    let key = MailboxKey::generate_for_tests().unwrap();
    let write_key = MailboxWriteKey::generate_for_tests()
        .unwrap()
        .public_key()
        .unwrap();
    let registry = MemoryMailboxRegistry::new();
    registry
        .register(
            &MailboxRegistration::sign(&key, 1, &write_key).unwrap(),
            open(4),
        )
        .unwrap();
    let node = PeerId::random();
    let auth = SubscribeAuth::new(&node, Arc::new(registry), None).unwrap();
    let hub = NotifyHub::new(NotifyLimits::new(Some(4), 8, 8).unwrap());
    let serving = NotifyServing::new(
        hub.clone(),
        Arc::new(auth),
        Arc::new(SwitchableSource::new(true)),
        Duration::from_secs(5),
    );
    let unfilled = ChallengeNonce::new([0; 32]);
    let signed = MailboxNotifySubscribe::sign(&key, &node.to_bytes(), &unfilled).unwrap();
    let mut written = Vec::new();
    let ended = Exchange {
        serving,
        kind: NotifyKind::Mailbox,
        source: SourceKeys::single_level(SourcePrefix::V4(1)),
        floor: None,
        reader: Cursor::new(signed.to_wire().encode().to_vec()),
        writer: &mut written,
    }
    .run()
    .await;
    assert_eq!(ended, None);
    assert!(
        written.is_empty(),
        "the client half read {} bytes",
        written.len()
    );
    assert_eq!(hub.held(), 0);
}

/// The node half of a stream: every byte with the moment it was written.
#[derive(Default)]
struct Timed(Vec<(tokio::time::Instant, u8)>);

impl AsyncWrite for Timed {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let now = tokio::time::Instant::now();
        self.0.extend(bytes.iter().map(|byte| (now, *byte)));
        Poll::Ready(Ok(bytes.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// The status byte that a node with `floor` writes for a mailbox it does not know, and
/// how long after the subscribe, when the check of the proof takes `work`; `None` when it
/// writes none. The client half goes on with `rest` after the subscribe.
async fn refused_status(
    floor: Option<Floor>,
    work: Duration,
    rest: impl AsyncRead + Unpin,
) -> Option<(Duration, u8)> {
    let key = MailboxKey::generate_for_tests().unwrap();
    let node = PeerId::random();
    let (entered, checking) = std::sync::mpsc::channel();
    let (go_on, stopped) = std::sync::mpsc::channel();
    let stopped = Mutex::new(stopped);
    let registry = EventfulRegistry {
        inner: MemoryMailboxRegistry::new(),
        after_read: move |_: &MemoryMailboxRegistry| {
            entered.send(()).unwrap();
            stopped.lock().unwrap().recv().unwrap();
        },
    };
    let auth = SubscribeAuth::new(&node, Arc::new(registry), None).unwrap();
    let signed = MailboxNotifySubscribe::sign(&key, &node.to_bytes(), &NONCE).unwrap();
    let mut written = Timed::default();
    let start = tokio::time::Instant::now();
    let exchange = Exchange {
        serving: NotifyServing::new(
            NotifyHub::new(NotifyLimits::new(Some(4), 8, 8).unwrap()),
            Arc::new(auth),
            test_source(),
            Duration::from_secs(5),
        ),
        kind: NotifyKind::Mailbox,
        source: SourceKeys::single_level(SourcePrefix::V4(1)),
        floor,
        reader: Cursor::new(signed.to_wire().encode().to_vec()).chain(rest),
        writer: &mut written,
    };
    let clock = async {
        while checking.try_recv().is_err() {
            tokio::task::yield_now().await;
        }
        tokio::time::advance(work).await;
        go_on.send(()).unwrap();
        std::future::pending::<()>().await;
    };
    // A stream that ends before its proof is checked ends the wait for the check too.
    tokio::select! {
        biased;
        _ = exchange.run() => {}
        () = clock => {}
    }
    let (nonce, status) = written.0.split_at(NONCE.as_bytes().len());
    assert!(nonce.iter().all(|(at, _)| *at == start));
    match status {
        [] => None,
        [(at, status)] => Some((*at - start, *status)),
        more => panic!("{} bytes after the nonce", more.len()),
    }
}

/// [`refused_status`] on a clock of its own, which starts at a whole step.
fn refused_after(floor: Option<Floor>, work: Duration) -> (Duration, u8) {
    let clock = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .unwrap();
    clock
        .block_on(refused_status(floor, work, Silent))
        .expect("a status")
}

/// The step of the stepped clock when it moves by itself, because every task waits.
const TICK: Duration = Duration::from_millis(1);

#[test]
fn a_refused_status_leaves_at_a_whole_multiple_in_a_named_network_and_else_at_once() {
    let denied = SubscribeStatus::Denied.to_byte();
    for (work, leaves_after) in STEPS {
        for floor in [Floor::UnlessSuccess, Floor::Always] {
            let (took, status) = refused_after(Some(floor), work);
            assert_eq!(status, denied);
            assert!(
                (leaves_after..leaves_after + TICK).contains(&took),
                "{floor:?}, {work:?} of work: {took:?}"
            );
        }
        assert_eq!(refused_after(None, work), (work, denied));
    }
}

#[tokio::test(start_paused = true)]
async fn a_client_that_sends_before_its_status_gets_none() {
    let early = Cursor::new(vec![1]).chain(Silent);
    assert_eq!(
        refused_status(Some(Floor::Always), Duration::ZERO, early).await,
        None
    );
}
