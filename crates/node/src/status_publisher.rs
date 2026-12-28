// SPDX-License-Identifier: AGPL-3.0-only
//! Publishes the node's health status: the adapter between the
//! running node and the file `pigeon-node health` reads.
//!
//! It follows the node's [`NodeEvent`]s to know how many listen addresses are
//! active, probes the store with [`MailboxStore::check_writable`], counts the
//! registered mailboxes against the admission policy, and rewrites
//! the status file whenever the listen set changes and on every interval. A
//! node that hangs or dies stops refreshing, so its status goes stale.

use std::{
    collections::HashSet,
    num::NonZeroU64,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use libp2p::Multiaddr;
use pigeon_crypto::clock::Clock;
use pigeon_platform::error_chain::chain_text;
use tokio::{sync::mpsc, time::MissedTickBehavior};

use crate::{
    config::MailboxAdmissionMode,
    forwarding::ForwardingCounts,
    node::NodeEvent,
    registry::{AdmissionPolicy, MailboxRegistry},
    status::{NodeStatus, unix_now},
    status_file::{remove_status, write_status},
    store::MailboxStore,
};

/// Keeps the status file of one node up to date.
pub struct StatusPublisher {
    data_dir: PathBuf,
    store: Arc<dyn MailboxStore>,
    registry: Arc<dyn MailboxRegistry>,
    admission: AdmissionPolicy,
    interval: Duration,
    clock: Arc<dyn Clock>,
    listening: HashSet<Multiaddr>,
    /// The peers with an authenticated connection, as the node last said.
    authenticated_peers: u32,
    /// Last probe result, to log a change once instead of every interval.
    store_was_writable: bool,
    /// Last mailbox count that was read, kept when a later read fails.
    registered_mailboxes: u64,
    /// Whether the last count read failed, to log a change once.
    count_was_readable: bool,
    /// The bytes that went through circuits at the node, as their relay or as one end.
    relayed_bytes: Arc<AtomicU64>,
    /// What each instance of the node passed on between two others.
    forwarding: Vec<ForwardingCounts>,
}

impl StatusPublisher {
    /// A publisher for the node whose data lives in `data_dir`, refreshing
    /// every `interval` and stamping each status with the time of `clock`. The
    /// status shows `admission` and how many mailboxes `registry` holds.
    #[must_use]
    pub fn new(
        data_dir: PathBuf,
        store: Arc<dyn MailboxStore>,
        registry: Arc<dyn MailboxRegistry>,
        admission: AdmissionPolicy,
        interval: Duration,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            data_dir,
            store,
            registry,
            admission,
            interval,
            clock,
            listening: HashSet::new(),
            authenticated_peers: 0,
            store_was_writable: true,
            registered_mailboxes: 0,
            count_was_readable: true,
            relayed_bytes: Arc::default(),
            forwarding: Vec::new(),
        }
    }

    /// Reports the bytes that `relayed` counts as those that went through circuits at the
    /// node.
    #[must_use]
    pub fn counting_relayed(mut self, relayed: Arc<AtomicU64>) -> Self {
        self.relayed_bytes = relayed;
        self
    }

    /// Reports the sums of `forwarding`, one for each instance of the node.
    #[must_use]
    pub fn counting_forwarded(mut self, forwarding: Vec<ForwardingCounts>) -> Self {
        self.forwarding = forwarding;
        self
    }

    /// The sum of one count over the instances of the node.
    fn forwarding_sum(&self, count: fn(&ForwardingCounts) -> u64) -> u64 {
        let counts = self.forwarding.iter().map(count);
        counts.fold(0, u64::saturating_add)
    }

    /// Updates the set of listen addresses and the count of authenticated
    /// peers. Returns whether either changed.
    pub fn observe(&mut self, event: &NodeEvent) -> bool {
        match event {
            NodeEvent::Listening(addr) => self.listening.insert(addr.clone()),
            NodeEvent::StoppedListening(addr) => self.listening.remove(addr),
            NodeEvent::AuthenticatedPeers(count) => {
                std::mem::replace(&mut self.authenticated_peers, *count) != *count
            }
            NodeEvent::PeerConnected(_) | NodeEvent::PeerDisconnected(_) => false,
        }
    }

    /// The status as of `now_unix_secs`, probing the store now.
    pub fn snapshot(&mut self, now_unix_secs: u64) -> NodeStatus {
        let store_writable = match self.store.check_writable() {
            Ok(()) => true,
            Err(err) => {
                if self.store_was_writable {
                    tracing::error!(error = %chain_text(&err), "the store is not writable");
                }
                false
            }
        };
        if store_writable && !self.store_was_writable {
            tracing::info!("the store is writable again");
        }
        self.store_was_writable = store_writable;
        let admission = match self.admission {
            AdmissionPolicy::Closed => MailboxAdmissionMode::Closed,
            AdmissionPolicy::Token { .. } => MailboxAdmissionMode::Token,
            AdmissionPolicy::Open { .. } => MailboxAdmissionMode::Open,
        };
        let max_mailboxes = self.admission.max_mailboxes().map_or(0, NonZeroU64::get);
        NodeStatus {
            updated_unix_secs: now_unix_secs,
            listen_addresses: u32::try_from(self.listening.len()).unwrap_or(u32::MAX),
            store_writable,
            admission,
            registered_mailboxes: self.read_registered_mailboxes(),
            max_mailboxes,
            authenticated_peers: self.authenticated_peers,
            relay_bytes: self.relayed_bytes.load(Ordering::Relaxed),
            forwarded_bytes: self.forwarding_sum(ForwardingCounts::bytes),
            forwarding_refused: self.forwarding_sum(ForwardingCounts::refused),
        }
    }

    /// The mailbox count now; the last good count when the read fails (the
    /// store probe already turns the node unhealthy when the store is broken).
    fn read_registered_mailboxes(&mut self) -> u64 {
        match self.registry.mailbox_count() {
            Ok(count) => {
                if !self.count_was_readable {
                    tracing::info!("the mailbox count is readable again");
                }
                self.count_was_readable = true;
                self.registered_mailboxes = count;
            }
            Err(err) => {
                if self.count_was_readable {
                    tracing::error!(error = %chain_text(&err), "cannot count the registered mailboxes");
                }
                self.count_was_readable = false;
            }
        }
        self.registered_mailboxes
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

    use pigeon_crypto::mailbox_registration::MailboxRegistration;
    use pigeon_platform::clock::SystemClock;
    use pigeon_proto::mailbox_id::MailboxId;

    use super::*;
    use crate::{
        health::{self, Unhealthy},
        registry::{
            Admission, MemoryMailboxRegistry, RegisterOutcome, StoredFloor,
            tests::{Owner, open},
        },
        status::STATUS_FILE,
        store::{MemoryMailboxStore, ProvenBlob, PutOutcome, StoreError, StoreLimits},
    };

    const LIMITS: StoreLimits = StoreLimits {
        max_total_bytes: 100,
        max_blobs_per_mailbox: 3,
        mailbox_slots: None,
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
        fn put(
            &self,
            mailbox_id: &MailboxId,
            write: &ProvenBlob<'_>,
        ) -> Result<PutOutcome, StoreError> {
            self.inner.put(mailbox_id, write)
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

    /// Registers a new mailbox with a real record, as a client would.
    fn register_new_mailbox(registry: &dyn MailboxRegistry) {
        let record = Owner::new().record(1);
        assert_eq!(
            registry.register(&record, open(100)).unwrap(),
            RegisterOutcome::Registered
        );
    }

    fn address(text: &str) -> Multiaddr {
        text.parse().unwrap()
    }

    fn publisher(dir: &tempfile::TempDir, store: Arc<SwitchableStore>) -> StatusPublisher {
        publisher_with(
            dir,
            store,
            Arc::new(MemoryMailboxRegistry::new()),
            AdmissionPolicy::Closed,
        )
    }

    fn publisher_with(
        dir: &tempfile::TempDir,
        store: Arc<SwitchableStore>,
        registry: Arc<dyn MailboxRegistry>,
        admission: AdmissionPolicy,
    ) -> StatusPublisher {
        StatusPublisher::new(
            dir.path().to_owned(),
            store,
            registry,
            admission,
            Duration::from_millis(20),
            Arc::new(SystemClock),
        )
    }

    #[test]
    fn the_snapshot_reports_admission_and_registered_over_max() {
        let dir = tempfile::tempdir().unwrap();
        let registry = Arc::new(MemoryMailboxRegistry::new());
        let policy = AdmissionPolicy::open(NonZeroU64::new(5).unwrap());
        let mut publisher = publisher_with(&dir, SwitchableStore::new(), registry.clone(), policy);
        let status = publisher.snapshot(1);
        assert_eq!(status.admission, MailboxAdmissionMode::Open);
        assert_eq!((status.registered_mailboxes, status.max_mailboxes), (0, 5));
        register_new_mailbox(&*registry);
        register_new_mailbox(&*registry);
        publisher.publish();
        let text = std::fs::read_to_string(dir.path().join(STATUS_FILE)).unwrap();
        let from_file = NodeStatus::parse(&text).unwrap();
        assert_eq!(
            from_file.admission_summary(),
            "admission=open mailboxes=2/5"
        );
    }

    #[test]
    fn the_count_of_authenticated_peers_reaches_the_status_and_only_a_change_asks_for_a_write() {
        let dir = tempfile::tempdir().unwrap();
        let mut publisher = publisher(&dir, SwitchableStore::new());
        assert_eq!(publisher.snapshot(1).authenticated_peers, 0);

        assert!(publisher.observe(&NodeEvent::AuthenticatedPeers(2)));
        assert!(!publisher.observe(&NodeEvent::AuthenticatedPeers(2)));

        publisher.publish();
        let text = std::fs::read_to_string(dir.path().join(STATUS_FILE)).unwrap();
        assert_eq!(NodeStatus::parse(&text).unwrap().authenticated_peers, 2);
        assert!(publisher.observe(&NodeEvent::AuthenticatedPeers(0)));
    }

    #[test]
    fn the_relayed_bytes_of_the_node_reach_the_status() {
        let dir = tempfile::tempdir().unwrap();
        let relayed = Arc::new(AtomicU64::new(0));
        let mut publisher =
            publisher(&dir, SwitchableStore::new()).counting_relayed(Arc::clone(&relayed));
        assert_eq!(publisher.snapshot(1).relay_bytes, 0);

        relayed.store(65_536, std::sync::atomic::Ordering::SeqCst);

        assert_eq!(publisher.snapshot(2).relay_bytes, 65_536);
    }

    #[test]
    fn the_status_has_the_sums_of_what_every_instance_forwarded_and_refused() {
        let dir = tempfile::tempdir().unwrap();
        let instances = [(65_536, 1), (4_096, 2)];
        let counts = instances.map(|(bytes, refused)| ForwardingCounts::of(bytes, refused));
        let mut publisher =
            publisher(&dir, SwitchableStore::new()).counting_forwarded(counts.to_vec());
        let status = publisher.snapshot(1);
        assert_eq!(
            (status.forwarded_bytes, status.forwarding_refused),
            (69_632, 3)
        );
    }

    #[test]
    fn a_closed_node_reports_closed_with_no_quota_but_still_counts_mailboxes() {
        let dir = tempfile::tempdir().unwrap();
        let registry = Arc::new(MemoryMailboxRegistry::new());
        register_new_mailbox(&*registry);
        let mut publisher = publisher_with(
            &dir,
            SwitchableStore::new(),
            registry,
            AdmissionPolicy::Closed,
        );
        let status = publisher.snapshot(1);
        assert_eq!(status.admission, MailboxAdmissionMode::Closed);
        assert_eq!((status.registered_mailboxes, status.max_mailboxes), (1, 0));
        assert_eq!(status.admission_summary(), "admission=closed mailboxes=1");
    }

    #[test]
    fn a_failing_count_keeps_the_last_good_value() {
        struct Flaky {
            inner: MemoryMailboxRegistry,
            failing: std::sync::atomic::AtomicBool,
        }
        impl MailboxRegistry for Flaky {
            fn register(
                &self,
                record: &MailboxRegistration,
                admission: Admission,
            ) -> Result<RegisterOutcome, StoreError> {
                self.inner.register(record, admission)
            }
            fn registration(
                &self,
                id: &MailboxId,
            ) -> Result<Option<MailboxRegistration>, StoreError> {
                self.inner.registration(id)
            }
            fn remove(&self, id: &MailboxId) -> Result<bool, StoreError> {
                self.inner.remove(id)
            }
            fn floor(&self, id: &MailboxId) -> Result<StoredFloor, StoreError> {
                self.inner.floor(id)
            }
            fn mailbox_count(&self) -> Result<u64, StoreError> {
                if self.failing.load(std::sync::atomic::Ordering::SeqCst) {
                    Err(StoreError::from(rusqlite::Error::InvalidQuery))
                } else {
                    self.inner.mailbox_count()
                }
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let registry = Arc::new(Flaky {
            inner: MemoryMailboxRegistry::new(),
            failing: false.into(),
        });
        register_new_mailbox(&*registry);
        let mut publisher = publisher_with(
            &dir,
            SwitchableStore::new(),
            registry.clone(),
            AdmissionPolicy::Closed,
        );
        assert_eq!(publisher.snapshot(1).registered_mailboxes, 1);
        registry
            .failing
            .store(true, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(publisher.snapshot(2).registered_mailboxes, 1);
        registry
            .failing
            .store(false, std::sync::atomic::Ordering::SeqCst);
        register_new_mailbox(&*registry);
        assert_eq!(publisher.snapshot(3).registered_mailboxes, 2);
    }

    fn verdict(dir: &tempfile::TempDir) -> Result<(), Unhealthy> {
        health::check(dir.path(), unix_now(&SystemClock), MAX_AGE)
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
