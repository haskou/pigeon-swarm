// SPDX-License-Identifier: AGPL-3.0-only
//! Publishes the node's health status (PS-099): the adapter between the
//! running node and the file `pigeon-node health` reads.
//!
//! It follows the node's [`NodeEvent`]s to know how many listen addresses are
//! active, probes the store with [`MailboxStore::check_writable`], and rewrites
//! the status file whenever the listen set changes and on every interval. A
//! node that hangs or dies stops refreshing, so its status goes stale.

use std::{collections::HashSet, path::PathBuf, sync::Arc, time::Duration};

use libp2p::Multiaddr;
use pigeon_crypto::clock::Clock;
use tokio::{sync::mpsc, time::MissedTickBehavior};

use crate::{
    node::NodeEvent,
    status::{NodeStatus, unix_now},
    status_file::{remove_status, write_status},
    store::MailboxStore,
};

/// Keeps the status file of one node up to date.
pub struct StatusPublisher {
    data_dir: PathBuf,
    store: Arc<dyn MailboxStore>,
    interval: Duration,
    clock: Arc<dyn Clock>,
    listening: HashSet<Multiaddr>,
    /// Last probe result, to log a change once instead of every interval.
    store_was_writable: bool,
}

impl StatusPublisher {
    /// A publisher for the node whose data lives in `data_dir`, refreshing
    /// every `interval` and stamping each status with the time of `clock`.
    #[must_use]
    pub fn new(
        data_dir: PathBuf,
        store: Arc<dyn MailboxStore>,
        interval: Duration,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            data_dir,
            store,
            interval,
            clock,
            listening: HashSet::new(),
            store_was_writable: true,
        }
    }

    /// Deletes a status left by a previous process. Call it before the node
    /// starts listening: a crashed predecessor's fresh-looking file must not
    /// vouch for the new process.
    pub fn discard_previous_status(&self) {
        if let Err(err) = remove_status(&self.data_dir) {
            tracing::warn!(%err, "cannot remove the previous status file");
        }
    }

    /// Updates the set of listen addresses. Returns whether it changed.
    pub fn observe(&mut self, event: &NodeEvent) -> bool {
        match event {
            NodeEvent::Listening(addr) => self.listening.insert(addr.clone()),
            NodeEvent::StoppedListening(addr) => self.listening.remove(addr),
            NodeEvent::PeerConnected(_) | NodeEvent::PeerDisconnected(_) => false,
        }
    }

    /// The status as of `now_unix_secs`, probing the store now.
    pub fn snapshot(&mut self, now_unix_secs: u64) -> NodeStatus {
        let store_writable = match self.store.check_writable() {
            Ok(()) => true,
            Err(err) => {
                if self.store_was_writable {
                    tracing::error!(%err, "the store is not writable");
                }
                false
            }
        };
        if store_writable && !self.store_was_writable {
            tracing::info!("the store is writable again");
        }
        self.store_was_writable = store_writable;
        NodeStatus {
            updated_unix_secs: now_unix_secs,
            listen_addresses: u32::try_from(self.listening.len()).unwrap_or(u32::MAX),
            store_writable,
        }
    }

    /// Probes and writes the status file. A failed write is logged; the file
    /// then ages out and `health` reports the node unhealthy.
    pub fn publish(&mut self) {
        let status = self.snapshot(unix_now(self.clock.as_ref()));
        if let Err(err) = write_status(&self.data_dir, &status) {
            tracing::error!(%err, "cannot write the status file");
        }
    }

    /// Publishes until `events` closes (the node stopped), then removes the
    /// status file. `on_event` sees every event first, so the caller can
    /// report it elsewhere without a second subscriber.
    pub async fn run(
        mut self,
        mut events: mpsc::UnboundedReceiver<NodeEvent>,
        mut on_event: impl FnMut(&NodeEvent),
    ) {
        let mut refresh = tokio::time::interval(self.interval);
        refresh.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                event = events.recv() => {
                    let Some(event) = event else { break };
                    on_event(&event);
                    if self.observe(&event) {
                        self.publish();
                    }
                }
                _ = refresh.tick() => self.publish(),
            }
        }
        if let Err(err) = remove_status(&self.data_dir) {
            tracing::warn!(%err, "cannot remove the status file at shutdown");
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use pigeon_proto::mailbox::MailboxId;

    use super::*;
    use crate::{
        clock::NodeClock,
        health::{self, Unhealthy},
        status::STATUS_FILE,
        store::{MemoryMailboxStore, PutOutcome, StoreError, StoreLimits},
    };

    const LIMITS: StoreLimits = StoreLimits {
        max_total_bytes: 100,
        max_blobs_per_mailbox: 3,
    };
    const MAX_AGE: u64 = 15;

    /// A store whose write probe can be switched to failing.
    struct SwitchableStore {
        inner: MemoryMailboxStore,
        writable: std::sync::atomic::AtomicBool,
    }

    impl SwitchableStore {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                inner: MemoryMailboxStore::new(LIMITS),
                writable: true.into(),
            })
        }

        fn set_writable(&self, writable: bool) {
            self.writable
                .store(writable, std::sync::atomic::Ordering::SeqCst);
        }
    }

    impl MailboxStore for SwitchableStore {
        fn put(&self, mailbox_id: &MailboxId, blob: &[u8]) -> Result<PutOutcome, StoreError> {
            self.inner.put(mailbox_id, blob)
        }

        fn get(
            &self,
            mailbox_id: &MailboxId,
            max_blobs: usize,
            max_bytes: usize,
        ) -> Result<Vec<Vec<u8>>, StoreError> {
            self.inner.get(mailbox_id, max_blobs, max_bytes)
        }

        fn blob_count(&self, mailbox_id: &MailboxId) -> Result<u64, StoreError> {
            self.inner.blob_count(mailbox_id)
        }

        fn check_writable(&self) -> Result<(), StoreError> {
            if self.writable.load(std::sync::atomic::Ordering::SeqCst) {
                Ok(())
            } else {
                Err(StoreError::from(rusqlite::Error::InvalidQuery))
            }
        }
    }

    fn address(text: &str) -> Multiaddr {
        text.parse().unwrap()
    }

    fn publisher(dir: &tempfile::TempDir, store: Arc<SwitchableStore>) -> StatusPublisher {
        StatusPublisher::new(
            dir.path().to_owned(),
            store,
            Duration::from_millis(20),
            Arc::new(NodeClock),
        )
    }

    fn verdict(dir: &tempfile::TempDir) -> Result<(), Unhealthy> {
        health::check(dir.path(), unix_now(&NodeClock), MAX_AGE)
    }

    #[test]
    fn listen_addresses_are_counted_without_duplicates() {
        let dir = tempfile::tempdir().unwrap();
        let mut publisher = publisher(&dir, SwitchableStore::new());
        let tcp = NodeEvent::Listening(address("/ip4/127.0.0.1/tcp/1"));
        let quic = NodeEvent::Listening(address("/ip4/127.0.0.1/udp/1/quic-v1"));
        assert!(publisher.observe(&tcp));
        assert!(!publisher.observe(&tcp));
        assert!(publisher.observe(&quic));
        assert_eq!(publisher.snapshot(5).listen_addresses, 2);
        let closed = NodeEvent::StoppedListening(address("/ip4/127.0.0.1/tcp/1"));
        assert!(publisher.observe(&closed));
        assert!(!publisher.observe(&closed));
        assert_eq!(publisher.snapshot(5).listen_addresses, 1);
    }

    #[test]
    fn peer_events_do_not_change_the_status() {
        let dir = tempfile::tempdir().unwrap();
        let mut publisher = publisher(&dir, SwitchableStore::new());
        let peer = libp2p::PeerId::random();
        assert!(!publisher.observe(&NodeEvent::PeerConnected(peer)));
        assert!(!publisher.observe(&NodeEvent::PeerDisconnected(peer)));
        assert_eq!(publisher.snapshot(5).listen_addresses, 0);
    }

    #[test]
    fn the_snapshot_reports_the_store_probe_and_recovers() {
        let dir = tempfile::tempdir().unwrap();
        let store = SwitchableStore::new();
        let mut publisher = publisher(&dir, store.clone());
        assert!(publisher.snapshot(1).store_writable);
        store.set_writable(false);
        assert!(!publisher.snapshot(2).store_writable);
        assert!(!publisher.snapshot(3).store_writable);
        store.set_writable(true);
        assert!(publisher.snapshot(4).store_writable);
    }

    #[test]
    fn health_follows_listening_and_the_store_through_the_published_file() {
        let dir = tempfile::tempdir().unwrap();
        let store = SwitchableStore::new();
        let mut publisher = publisher(&dir, store.clone());
        publisher.publish();
        assert_eq!(verdict(&dir), Err(Unhealthy::NotListening));

        publisher.observe(&NodeEvent::Listening(address("/ip4/127.0.0.1/tcp/1")));
        publisher.publish();
        assert_eq!(verdict(&dir), Ok(()));

        store.set_writable(false);
        publisher.publish();
        assert_eq!(verdict(&dir), Err(Unhealthy::StoreNotWritable));

        store.set_writable(true);
        publisher.observe(&NodeEvent::StoppedListening(address(
            "/ip4/127.0.0.1/tcp/1",
        )));
        publisher.publish();
        assert_eq!(verdict(&dir), Err(Unhealthy::NotListening));
    }

    #[test]
    fn a_status_left_by_a_previous_process_is_discarded() {
        let dir = tempfile::tempdir().unwrap();
        let store = SwitchableStore::new();
        let mut previous = publisher(&dir, store.clone());
        previous.observe(&NodeEvent::Listening(address("/ip4/127.0.0.1/tcp/1")));
        previous.publish();
        assert_eq!(verdict(&dir), Ok(()));

        publisher(&dir, store).discard_previous_status();
        assert_eq!(verdict(&dir), Err(Unhealthy::StatusMissing));
    }

    async fn eventually(mut condition: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !condition() {
            assert!(Instant::now() < deadline, "condition not reached in time");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn run_publishes_on_events_refreshes_and_removes_the_file_at_the_end() {
        let dir = tempfile::tempdir().unwrap();
        let store = SwitchableStore::new();
        let (events, receiver) = mpsc::unbounded_channel();
        let seen = Arc::new(std::sync::Mutex::new(0_usize));
        let counter = seen.clone();
        let task = tokio::spawn(
            publisher(&dir, store.clone()).run(receiver, move |_| *counter.lock().unwrap() += 1),
        );

        eventually(|| verdict(&dir) == Err(Unhealthy::NotListening)).await;
        events
            .send(NodeEvent::Listening(address("/ip4/127.0.0.1/tcp/1")))
            .unwrap();
        eventually(|| verdict(&dir).is_ok()).await;
        // The probe is repeated on the interval, with no event involved.
        store.set_writable(false);
        eventually(|| verdict(&dir) == Err(Unhealthy::StoreNotWritable)).await;

        drop(events);
        task.await.unwrap();
        assert_eq!(*seen.lock().unwrap(), 1);
        assert!(!dir.path().join(STATUS_FILE).exists());
        assert_eq!(verdict(&dir), Err(Unhealthy::StatusMissing));
    }
}
