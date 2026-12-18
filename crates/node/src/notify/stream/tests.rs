// SPDX-License-Identifier: AGPL-3.0-only
//! The order of rule 3 item 3 inside one stream: a registration that is
//! rotated after the proof was verified and before the place was taken ends in
//! the denied status, as at the verify.

use std::{
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::{Duration, Instant},
};

use libp2p::{
    PeerId,
    futures::{
        AsyncRead,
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

/// A registry that stores `rotated` right after the first read of the
/// registration, the one of the verify.
struct RotatingRegistry {
    inner: MemoryMailboxRegistry,
    rotated: MailboxRegistration,
    reads: AtomicUsize,
}

impl MailboxRegistry for RotatingRegistry {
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
        if self.reads.fetch_add(1, Ordering::SeqCst) == 0 {
            self.inner.register(&self.rotated, open(4))?;
        }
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
    let registry = RotatingRegistry {
        inner: MemoryMailboxRegistry::new(),
        rotated: if rotate { second } else { first },
        reads: AtomicUsize::new(0),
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
