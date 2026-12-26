// SPDX-License-Identifier: AGPL-3.0-only
//! The invitation of device linking on the real wire (ADR 0025): the `sdk`
//! against the real `pigeon-node` binary over TCP on the loopback address.
//! The temporary identity, the bundle, the proofs and the node's checks are
//! the real ones. The blobs the existing device puts are opaque bytes: the
//! provisioning itself belongs to the next card.
//!
//! A few cases wrap the real connector to inject what a real node cannot be
//! asked to do (lose a binding at a chosen moment, fail one stream, report
//! another peer id); the node behind the wrapper is still the real one.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::support;
use crate::support::ids::lower_fingerprint;

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime},
};

use libp2p::{Multiaddr, multiaddr::Protocol};
use pigeon_crypto::{
    account::ACCOUNT_ID_LEN,
    clock::Clock,
    identity_records::linking_bundle::{
        bundle::LinkingBundle,
        temporary::{TemporaryIdentity, sign_linking_bundle},
        verified::VerifiedLinkingBundle,
    },
    mailbox_write_proof::BlobDigest,
};
use pigeon_libp2p_client::{
    Libp2pConnector,
    libp2p_node::{ClassN, Libp2pNode},
};
use pigeon_platform::clock::{ManualClock, SystemClock};
use pigeon_proto::mailbox_v1::{
    ErrorCode, IntroBlobName, IntroBlobNames, IntroTicket, LinkingBundleBytes,
    limits::MAX_BLOB_BYTES,
};
use pigeon_sdk::{
    Invitation, LinkingCode, LinkingError, PollOutcome, connect_to_node,
    error::TransportError,
    linking::{DELIVERY_GRACE, INVITATION_LIFETIME, Phase},
    port::{LinkingConnector, LinkingNode},
};
use support::node_process::NodeProcess;

/// A provisioning-sized stand-in: the intro queue takes at least the 16 KiB
/// bucket (ADR 0021 section 2.7).
const BLOB_BYTES: usize = 16 * 1024;

/// The flags of a node that takes only one publish per prefix and hour.
const ONE_PUBLISH: [&str; 8] = [
    "--mailbox-admission",
    "open",
    "--max-mailboxes",
    "16",
    "--linking-publish-per-hour",
    "1",
    "--linking-publish-burst",
    "1",
];

fn blob(fill: u8) -> Vec<u8> {
    vec![fill; BLOB_BYTES]
}

fn peer_of(address: &str) -> Vec<u8> {
    let address: Multiaddr = address.parse().unwrap();
    match address.iter().last() {
        Some(Protocol::P2p(peer)) => peer.to_bytes(),
        other => panic!("no peer id in {other:?}"),
    }
}

fn manual_clock_now() -> Arc<ManualClock> {
    Arc::new(ManualClock::at(SystemTime::now()))
}

async fn publish(address: &str, clock: Arc<dyn Clock>) -> Invitation<Libp2pConnector> {
    Invitation::publish(crate::support::connector(), &[address.to_owned()], clock)
        .await
        .unwrap()
}

/// The existing device's side up to E5 (ADR 0025 section 2.7): dial the node
/// of the code with the peer check, fetch the bundle by the code's account,
/// and verify it against the code. Returns the connection and the witness.
async fn existing_device_verifies(
    code: &LinkingCode,
) -> (Libp2pNode<ClassN>, VerifiedLinkingBundle) {
    let mut node = connect_to_node(&crate::support::connector(), code.node_address())
        .await
        .unwrap();
    let bytes = node
        .fetch_linking_bundle(code.temporary_id())
        .await
        .unwrap();
    let bundle = LinkingBundle::parse(bytes.as_bytes()).unwrap();
    let verified = VerifiedLinkingBundle::verify_for_code(
        bundle,
        code.temporary_id(),
        &lower_fingerprint(code.fingerprint()),
    )
    .unwrap();
    (node, verified)
}

/// The existing device puts one blob into the temporary queue, on a
/// connection of its own, as E9 does.
async fn existing_device_puts(code: &LinkingCode, fill: u8) {
    let (mut node, verified) = existing_device_verifies(code).await;
    let ticket = node
        .reserve_linking_intro(&verified, support::TestSender::new().permit())
        .await
        .unwrap();
    node.put_linking_intro(
        &verified,
        ticket,
        blob(fill),
        support::TestSender::new().permit(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn the_code_names_the_node_that_holds_the_published_bundle() {
    let (_node, address) = NodeProcess::mailboxes();
    let invitation = publish(&address, Arc::new(SystemClock)).await;
    let code = invitation.code().unwrap();
    assert_eq!(code.node_peer_id().to_bytes(), peer_of(&address));
    assert_eq!(
        LinkingCode::parse(&code.to_text()).unwrap().temporary_id(),
        code.temporary_id()
    );
    // The bundle the code names is already at the node (N0), and it is the one
    // the code's fingerprint pins.
    let (_connection, verified) = existing_device_verifies(code).await;
    assert_eq!(verified.temporary_id().as_bytes(), code.temporary_id());
    assert_eq!(verified.fingerprint().as_bytes(), code.fingerprint());
}

#[tokio::test]
async fn a_node_that_refuses_the_publish_gives_no_invitation_and_no_code() {
    let node = NodeProcess::spawn_with(&ONE_PUBLISH);
    let address = node.address();
    let first = publish(&address, Arc::new(SystemClock)).await;
    let refused = Invitation::publish(
        crate::support::connector(),
        std::slice::from_ref(&address),
        Arc::new(SystemClock),
    )
    .await;
    assert_eq!(
        refused.err(),
        Some(LinkingError::Transport(TransportError::Rejected(
            ErrorCode::QuotaExceeded
        )))
    );
    drop(first);
}

#[tokio::test]
async fn a_refusal_makes_the_next_node_run_and_the_code_names_the_one_that_accepted() {
    let full = NodeProcess::spawn_with(&ONE_PUBLISH);
    let full_address = full.address();
    let (_open, open_address) = NodeProcess::mailboxes();
    let _taken = publish(&full_address, Arc::new(SystemClock)).await;
    let second = Invitation::publish(
        crate::support::connector(),
        &[full_address.clone(), open_address.clone()],
        Arc::new(SystemClock),
    )
    .await
    .unwrap();
    let code = second.code().unwrap();
    assert_eq!(code.node_peer_id().to_bytes(), peer_of(&open_address));
    assert_ne!(code.node_peer_id().to_bytes(), peer_of(&full_address));
}

#[tokio::test]
async fn without_a_candidate_nothing_is_published() {
    let result = Invitation::publish(crate::support::connector(), &[], Arc::new(SystemClock)).await;
    assert_eq!(result.err(), Some(LinkingError::NoNodeAddress));
}

#[tokio::test]
async fn an_address_that_cannot_go_into_a_code_is_refused_before_anything_is_sent() {
    let result = Invitation::publish(
        crate::support::connector(),
        &["/ip4/127.0.0.1/tcp/4001".to_owned()],
        Arc::new(SystemClock),
    )
    .await;
    assert!(matches!(result.err(), Some(LinkingError::Code(_))));
}

#[tokio::test]
async fn a_clock_that_is_an_hour_slow_is_corrected_once_with_the_node_time() {
    let (_node, address) = NodeProcess::mailboxes();
    let slow = Arc::new(ManualClock::at(
        SystemTime::now() - Duration::from_secs(3600),
    ));
    let invitation = publish(&address, slow).await;
    let (_connection, verified) = existing_device_verifies(invitation.code().unwrap()).await;
    let now_ms = u64::try_from(
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap();
    // The bundle carries the node's time, not the hour-old local time.
    assert!(now_ms.abs_diff(verified.created_at_ms()) < 60_000);
}

#[tokio::test]
async fn the_existing_device_sees_what_it_put_once_and_a_later_blob_when_it_comes() {
    let (_node, address) = NodeProcess::mailboxes();
    let mut invitation = publish(&address, Arc::new(SystemClock)).await;
    let code = invitation.code().unwrap().clone();
    assert_eq!(invitation.poll().await.unwrap(), PollOutcome::Empty);
    existing_device_puts(&code, 0xA1).await;
    assert_eq!(
        invitation.poll().await.unwrap(),
        PollOutcome::Blobs(vec![blob(0xA1)])
    );
    // ReadIntro removes nothing, but a blob is handed out once.
    assert_eq!(invitation.poll().await.unwrap(), PollOutcome::Empty);
    existing_device_puts(&code, 0xB2).await;
    assert_eq!(
        invitation.poll().await.unwrap(),
        PollOutcome::Blobs(vec![blob(0xB2)])
    );
}

#[tokio::test]
async fn a_node_that_proves_another_peer_id_is_refused_before_a_request() {
    let (_node, address) = NodeProcess::mailboxes();
    let mut other: Multiaddr = address.parse().unwrap();
    other.pop();
    let wrong = other.with(Protocol::P2p(libp2p::PeerId::random()));
    let result = connect_to_node(&crate::support::connector(), &wrong).await;
    assert!(matches!(result.err(), Some(LinkingError::Transport(_))));
}

#[tokio::test]
async fn a_connection_that_reports_another_peer_id_is_refused_by_the_sdk_itself() {
    let (_node, address) = NodeProcess::mailboxes();
    let hooks = Hooks::default();
    hooks.report_another_peer_id.store(true, Ordering::SeqCst);
    let connector = Hooked::new(&hooks);
    let result = connect_to_node(&connector, &address.parse().unwrap()).await;
    assert_eq!(result.err(), Some(LinkingError::PeerIdMismatch));
}

#[tokio::test]
async fn an_address_without_a_peer_id_is_refused_by_the_peer_check() {
    let result = connect_to_node(
        &crate::support::connector(),
        &"/ip4/127.0.0.1/tcp/4001".parse().unwrap(),
    )
    .await;
    assert_eq!(
        result.err(),
        Some(LinkingError::Transport(TransportError::InvalidAddress))
    );
}

#[tokio::test]
async fn completing_withdraws_the_invitation_and_the_code_works_no_more() {
    let (_node, address) = NodeProcess::mailboxes();
    let invitation = publish(&address, Arc::new(SystemClock)).await;
    let code = invitation.code().unwrap().clone();
    let (mut existing, verified) = existing_device_verifies(&code).await;
    invitation.complete().await.unwrap();
    // A second attempt with the same code fails at every step.
    let mut later = connect_to_node(&crate::support::connector(), code.node_address())
        .await
        .unwrap();
    assert_eq!(
        later.fetch_linking_bundle(code.temporary_id()).await.err(),
        Some(TransportError::Rejected(ErrorCode::Denied))
    );
    assert_eq!(
        existing
            .reserve_linking_intro(&verified, support::TestSender::new().permit())
            .await
            .err(),
        Some(TransportError::Rejected(ErrorCode::Denied))
    );
    let spent = IntroTicket::new([7; 32]);
    assert_eq!(
        existing
            .put_linking_intro(
                &verified,
                spent,
                blob(1),
                support::TestSender::new().permit()
            )
            .await
            .err(),
        Some(TransportError::Rejected(ErrorCode::Denied))
    );
}

#[tokio::test]
async fn cancelling_withdraws_the_invitation_at_the_node() {
    let (_node, address) = NodeProcess::mailboxes();
    let invitation = publish(&address, Arc::new(SystemClock)).await;
    let code = invitation.code().unwrap().clone();
    invitation.cancel().await.unwrap();
    let mut node = connect_to_node(&crate::support::connector(), code.node_address())
        .await
        .unwrap();
    assert_eq!(
        node.fetch_linking_bundle(code.temporary_id()).await.err(),
        Some(TransportError::Rejected(ErrorCode::Denied))
    );
}

#[tokio::test]
async fn a_cancelled_invitation_does_not_reset_the_publish_rate() {
    let node = NodeProcess::spawn_with(&ONE_PUBLISH);
    let address = node.address();
    // The publish rate is the node's, apart from the bundles it holds: closing
    // the invitation does not give the hour's one publish back. (The per-prefix
    // cap of live bundles cannot be filled from here: the temporary id is
    // random, so two invitations do not share a prefix on demand.)
    let first = publish(&address, Arc::new(SystemClock)).await;
    first.cancel().await.unwrap();
    let again = Invitation::publish(
        crate::support::connector(),
        &[address],
        Arc::new(SystemClock),
    )
    .await;
    assert_eq!(
        again.err(),
        Some(LinkingError::Transport(TransportError::Rejected(
            ErrorCode::QuotaExceeded
        ))),
        "the publish rate still binds after a close"
    );
}

#[tokio::test]
async fn the_code_is_shown_for_two_minutes_and_the_invitation_reads_for_one_more() {
    let (_node, address) = NodeProcess::mailboxes();
    let clock = manual_clock_now();
    let mut invitation = publish(&address, clock.clone()).await;
    assert_eq!(invitation.phase(), Phase::Showing);
    assert!(invitation.code().is_ok());

    clock.advance(
        INVITATION_LIFETIME
            .checked_sub(Duration::from_secs(1))
            .unwrap(),
    );
    assert_eq!(invitation.phase(), Phase::Showing);
    assert!(invitation.code().is_ok());

    clock.advance(Duration::from_secs(1));
    assert_eq!(invitation.phase(), Phase::Delivery);
    assert_eq!(invitation.code().err(), Some(LinkingError::CodeExpired));
    // Still reading: a provisioning in flight can land during the grace.
    assert_eq!(invitation.poll().await.unwrap(), PollOutcome::Empty);

    clock.advance(DELIVERY_GRACE.checked_sub(Duration::from_secs(1)).unwrap());
    assert_eq!(invitation.phase(), Phase::Delivery);
    assert_eq!(invitation.poll().await.unwrap(), PollOutcome::Empty);

    clock.advance(Duration::from_secs(1));
    assert_eq!(invitation.phase(), Phase::Ended);
}

#[tokio::test]
async fn at_the_end_of_the_grace_the_invitation_is_wiped_and_closed() {
    let (_node, address) = NodeProcess::mailboxes();
    let clock = manual_clock_now();
    let mut invitation = publish(&address, clock.clone()).await;
    let code = invitation.code().unwrap().clone();
    clock.advance(INVITATION_LIFETIME + DELIVERY_GRACE);
    assert_eq!(invitation.poll().await.unwrap(), PollOutcome::Expired);
    // The invitation is over for good.
    assert_eq!(invitation.poll().await.err(), Some(LinkingError::Ended));
    assert_eq!(invitation.code().err(), Some(LinkingError::Ended));
    assert_eq!(invitation.phase(), Phase::Ended);
    // The last close reached the node (this node still held the invitation,
    // whose own windows run on its clock).
    let mut node = connect_to_node(&crate::support::connector(), code.node_address())
        .await
        .unwrap();
    assert_eq!(
        node.fetch_linking_bundle(code.temporary_id()).await.err(),
        Some(TransportError::Rejected(ErrorCode::Denied))
    );
}

#[tokio::test]
async fn a_denied_read_restarts_the_invitation_with_new_values() {
    let (_node, address) = NodeProcess::mailboxes();
    let hooks = Hooks::default();
    let mut invitation = Invitation::publish(
        Hooked::new(&hooks),
        std::slice::from_ref(&address),
        Arc::new(SystemClock),
    )
    .await
    .unwrap();
    let old = invitation.code().unwrap().clone();
    // The node loses the binding: its next read of the queue is DENIED.
    hooks
        .lose_binding_before_next_read
        .store(true, Ordering::SeqCst);
    assert_eq!(invitation.poll().await.unwrap(), PollOutcome::Restarted);
    let new = invitation.code().unwrap().clone();
    assert_ne!(new.temporary_id(), old.temporary_id());
    assert_ne!(new.nonce(), old.nonce());
    assert_ne!(new.fingerprint(), old.fingerprint());
    assert_eq!(new.node_peer_id(), old.node_peer_id());
    // The new invitation is published (N0) and works; the old one is gone.
    let (_connection, verified) = existing_device_verifies(&new).await;
    assert_eq!(verified.temporary_id().as_bytes(), new.temporary_id());
    let mut node = connect_to_node(&crate::support::connector(), old.node_address())
        .await
        .unwrap();
    assert_eq!(
        node.fetch_linking_bundle(old.temporary_id()).await.err(),
        Some(TransportError::Rejected(ErrorCode::Denied))
    );
    existing_device_puts(&new, 0xC3).await;
    assert_eq!(
        invitation.poll().await.unwrap(),
        PollOutcome::Blobs(vec![blob(0xC3)])
    );
}

#[tokio::test]
async fn two_restarts_in_a_row_beside_another_live_invitation_both_publish() {
    let (_node, address) = NodeProcess::mailboxes();
    // The node holds two live invitations per source prefix: this one and the
    // restarting one.
    let _other = publish(&address, Arc::new(SystemClock)).await;
    let hooks = Hooks::default();
    let mut invitation = Invitation::publish(
        Hooked::new(&hooks),
        std::slice::from_ref(&address),
        Arc::new(SystemClock),
    )
    .await
    .unwrap();
    for _ in 0..2 {
        let old = invitation.code().unwrap().clone();
        // A read refused while the node still holds the invitation: the
        // restart must give its slot back before it publishes.
        hooks.deny_next_read.store(true, Ordering::SeqCst);
        assert_eq!(invitation.poll().await.unwrap(), PollOutcome::Restarted);
        let mut node = connect_to_node(&crate::support::connector(), old.node_address())
            .await
            .unwrap();
        assert_eq!(
            node.fetch_linking_bundle(old.temporary_id()).await.err(),
            Some(TransportError::Rejected(ErrorCode::Denied)),
            "the old invitation is withdrawn at the node"
        );
    }
}

#[tokio::test]
async fn a_restart_that_finds_no_node_ends_the_invitation() {
    let node = NodeProcess::spawn_with(&ONE_PUBLISH);
    let address = node.address();
    let hooks = Hooks::default();
    let mut invitation =
        Invitation::publish(Hooked::new(&hooks), &[address], Arc::new(SystemClock))
            .await
            .unwrap();
    // The only publish of the hour is spent, so the restart is refused.
    hooks
        .lose_binding_before_next_read
        .store(true, Ordering::SeqCst);
    assert_eq!(
        invitation.poll().await.err(),
        Some(LinkingError::Transport(TransportError::Rejected(
            ErrorCode::QuotaExceeded
        )))
    );
    assert_eq!(invitation.poll().await.err(), Some(LinkingError::Ended));
    assert_eq!(invitation.code().err(), Some(LinkingError::Ended));
}

#[tokio::test]
async fn a_failed_stream_drops_the_connection_and_the_next_read_dials_again() {
    let (_node, address) = NodeProcess::mailboxes();
    let hooks = Hooks::default();
    let mut invitation =
        Invitation::publish(Hooked::new(&hooks), &[address], Arc::new(SystemClock))
            .await
            .unwrap();
    assert_eq!(hooks.connections.load(Ordering::SeqCst), 1);
    hooks.fail_next_read.store(true, Ordering::SeqCst);
    assert!(matches!(
        invitation.poll().await.err(),
        Some(LinkingError::Transport(TransportError::Request(_)))
    ));
    assert_eq!(invitation.poll().await.unwrap(), PollOutcome::Empty);
    assert_eq!(hooks.connections.load(Ordering::SeqCst), 2);
}

// What the injected cases change on the wrapped real connector.
#[derive(Default, Clone)]
struct Hooks {
    /// The next `ReadIntro` is preceded by a real `CloseLinking` of the same
    /// invitation, so the real node answers it `DENIED`.
    lose_binding_before_next_read: Arc<AtomicBool>,
    /// The next `ReadIntro` is answered `DENIED` by the wrapper while the node
    /// still holds the invitation (a challenge the node dropped).
    deny_next_read: Arc<AtomicBool>,
    /// The next `ReadIntro` fails on the stream.
    fail_next_read: Arc<AtomicBool>,
    /// The connection reports a peer id other than the one it proved.
    report_another_peer_id: Arc<AtomicBool>,
    /// How many connections were opened.
    connections: Arc<AtomicUsize>,
}

struct Hooked {
    hooks: Hooks,
}

impl Hooked {
    fn new(hooks: &Hooks) -> Self {
        Self {
            hooks: hooks.clone(),
        }
    }
}

struct HookedNode {
    inner: Libp2pNode<ClassN>,
    hooks: Hooks,
}

impl LinkingConnector for Hooked {
    type Node = HookedNode;

    async fn connect_linking(
        &self,
        network: &pigeon_sdk::NetworkId,
        address: &str,
    ) -> Result<HookedNode, TransportError> {
        self.hooks.connections.fetch_add(1, Ordering::SeqCst);
        Ok(HookedNode {
            inner: crate::support::connector()
                .connect_linking(network, address)
                .await?,
            hooks: self.hooks.clone(),
        })
    }
}

impl LinkingNode for HookedNode {
    fn node_peer_id(&self) -> Vec<u8> {
        if self.hooks.report_another_peer_id.load(Ordering::SeqCst) {
            return vec![1, 2, 3];
        }
        LinkingNode::node_peer_id(&self.inner)
    }

    async fn publish_linking_bundle(
        &mut self,
        bundle: &VerifiedLinkingBundle,
    ) -> Result<(), TransportError> {
        self.inner.publish_linking_bundle(bundle).await
    }

    async fn fetch_linking_bundle(
        &mut self,
        account_id: &[u8; ACCOUNT_ID_LEN],
    ) -> Result<LinkingBundleBytes, TransportError> {
        self.inner.fetch_linking_bundle(account_id).await
    }

    async fn close_linking(&mut self, identity: &TemporaryIdentity) -> Result<(), TransportError> {
        self.inner.close_linking(identity).await
    }

    async fn reserve_linking_intro(
        &mut self,
        bundle: &VerifiedLinkingBundle,
        permit: pigeon_sdk::port::SendPermit<'_>,
    ) -> Result<IntroTicket, TransportError> {
        self.inner.reserve_linking_intro(bundle, permit).await
    }

    async fn put_linking_intro(
        &mut self,
        bundle: &VerifiedLinkingBundle,
        ticket: IntroTicket,
        blob: Vec<u8>,
        permit: pigeon_sdk::port::SendPermit<'_>,
    ) -> Result<(), TransportError> {
        self.inner
            .put_linking_intro(bundle, ticket, blob, permit)
            .await
    }

    async fn read_linking_intro(
        &mut self,
        identity: &TemporaryIdentity,
    ) -> Result<Vec<Vec<u8>>, TransportError> {
        if self.hooks.deny_next_read.swap(false, Ordering::SeqCst) {
            return Err(TransportError::Rejected(ErrorCode::Denied));
        }
        if self.hooks.fail_next_read.swap(false, Ordering::SeqCst) {
            return Err(TransportError::request(std::io::Error::other(
                "injected stream failure",
            )));
        }
        if self
            .hooks
            .lose_binding_before_next_read
            .swap(false, Ordering::SeqCst)
        {
            self.inner.close_linking(identity).await?;
        }
        self.inner.read_linking_intro(identity).await
    }

    async fn confirm_linking_intro(
        &mut self,
        identity: &TemporaryIdentity,
        names: &IntroBlobNames,
    ) -> Result<(), TransportError> {
        self.inner.confirm_linking_intro(identity, names).await
    }
}

// ---- the confirm of the temporary intro queue on the real wire (ADR
// 0025 sections 2.6.8 and 2.8.3, risk R2). The confirm answer does not say how
// many blobs it deleted, so only a read after it shows that a wrong queue key,
// nonce purpose or name made it a silent no-op. These cases read.

fn epoch_ms() -> u64 {
    u64::try_from(
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap()
}

fn name_of(blob: &[u8]) -> IntroBlobName {
    IntroBlobName::new(*BlobDigest::of(blob).as_bytes())
}

fn names_of(blobs: &[Vec<u8>]) -> IntroBlobNames {
    let mut names: Vec<IntroBlobName> = blobs.iter().map(|blob| name_of(blob)).collect();
    names.sort();
    IntroBlobNames::new(names).unwrap()
}

/// The smallest blob the node's intro queue takes today is 4 KiB + 1; this is
/// 16 KiB, the bucket that spec section 3.11.1 makes the floor, so the case holds before and
/// after it.
const JUNK_BLOB_BYTES: usize = 16 * 1024;

/// A blob of `length` bytes, told apart from the others by `fill`.
fn blob_of(fill: u8, length: usize) -> Vec<u8> {
    vec![fill; length]
}

/// A new device's published invitation at a node: its temporary identity and
/// the verified bundle the existing device would hold, and the address.
struct QueueAtNode {
    identity: TemporaryIdentity,
    bundle: VerifiedLinkingBundle,
    address: String,
    // Kept so the node outlives the case.
    _node: NodeProcess,
}

impl QueueAtNode {
    async fn at(node: NodeProcess) -> Self {
        let address = node.address();
        let identity = TemporaryIdentity::generate(&SystemClock).unwrap();
        let bundle = sign_linking_bundle(&identity, epoch_ms()).unwrap();
        let mut reader = connect_linking_node(&address).await;
        reader.publish_linking_bundle(&bundle).await.unwrap();
        Self {
            identity,
            bundle,
            address,
            _node: node,
        }
    }

    /// A writer on a connection of its own: one ticket and one put.
    async fn writes(&self, blob: Vec<u8>) -> Result<(), TransportError> {
        let mut writer = connect_linking_node(&self.address).await;
        let ticket = writer
            .reserve_linking_intro(&self.bundle, support::TestSender::new().permit())
            .await
            .unwrap();
        writer
            .put_linking_intro(
                &self.bundle,
                ticket,
                blob,
                support::TestSender::new().permit(),
            )
            .await
    }

    async fn reads(&self) -> Vec<Vec<u8>> {
        let mut reader = connect_linking_node(&self.address).await;
        reader.read_linking_intro(&self.identity).await.unwrap()
    }

    async fn confirms(&self, names: &IntroBlobNames) -> Result<(), TransportError> {
        let mut reader = connect_linking_node(&self.address).await;
        reader.confirm_linking_intro(&self.identity, names).await
    }
}

async fn connect_linking_node(address: &str) -> Libp2pNode<ClassN> {
    crate::support::connector()
        .connect_linking(&pigeon_sdk::NetworkId::public(), address)
        .await
        .unwrap()
}

#[tokio::test]
async fn a_confirm_deletes_the_named_blobs_of_the_queue_and_only_those() {
    let invitation = QueueAtNode::at(NodeProcess::spawn()).await;
    let blobs = [
        blob_of(1, JUNK_BLOB_BYTES),
        blob_of(2, JUNK_BLOB_BYTES),
        blob_of(3, JUNK_BLOB_BYTES),
    ];
    for blob in &blobs {
        invitation.writes(blob.clone()).await.unwrap();
    }
    assert_eq!(invitation.reads().await, blobs.to_vec());

    invitation.confirms(&names_of(&blobs[..2])).await.unwrap();

    assert_eq!(invitation.reads().await, vec![blobs[2].clone()]);
}

#[tokio::test]
async fn a_confirm_of_a_name_the_queue_does_not_hold_deletes_nothing_and_is_no_error() {
    let invitation = QueueAtNode::at(NodeProcess::spawn()).await;
    let held = blob_of(1, JUNK_BLOB_BYTES);
    invitation.writes(held.clone()).await.unwrap();

    invitation
        .confirms(&names_of(&[blob_of(9, JUNK_BLOB_BYTES)]))
        .await
        .unwrap();

    assert_eq!(invitation.reads().await, vec![held]);
}

/// R2 of ADR 0025 under the per-(prefix, queue) sub-cap of spec section 4.5.8. The inputs
/// are named here so a change of the bound changes one place.
///
/// At the default quota of 1 GiB the cap of one temporary queue is 1 MiB and
/// one source prefix may hold a quarter of it, 256 KiB. One prefix can no longer
/// fill the queue: an observer needs four prefixes with 256 KiB each (pinned
/// against the node by `intro_storage::one_prefix_cannot_fill_an_intro_queue_but_four_prefixes_do`).
/// Over the loopback the observer and the existing device share one prefix and
/// this test cannot add more, so it pins what one prefix does: a single blob of
/// the observer, however small, leaves the same prefix less than 256 KiB of its
/// sub-cap, so the existing device (same prefix) is refused. That is the cost
/// of an observer in the existing device's own network prefix (one ticket); the
/// retry of the existing device ends it when the reader confirms the junk.
#[tokio::test]
async fn the_r2_bound_a_prefix_holds_a_quarter_of_the_queue_so_one_observer_blob_blocks_the_prefix()
{
    // Inputs of the bound.
    const SUB_CAP_BYTES: usize = MAX_BLOB_BYTES;
    const PROVISIONING_BYTES: usize = MAX_BLOB_BYTES;
    // The node's default quota (`--max-total-bytes`, 1 GiB), passed explicitly
    // so that this line is the one to change when the bound is.
    const QUOTA_BYTES: u64 = 1 << 30;

    for observer_blobs in [0_u8, 1] {
        let quota = QUOTA_BYTES.to_string();
        let node = NodeProcess::spawn_with(&[
            "--mailbox-admission",
            "open",
            "--max-mailboxes",
            "16",
            "--max-total-bytes",
            &quota,
        ]);
        let invitation = QueueAtNode::at(node).await;
        for index in 0..observer_blobs {
            invitation
                .writes(blob_of(index, JUNK_BLOB_BYTES))
                .await
                .unwrap();
        }

        let provisioning = invitation.writes(blob_of(0xEE, PROVISIONING_BYTES)).await;

        if observer_blobs == 0 {
            assert_eq!(
                provisioning,
                Ok(()),
                "a prefix may hold {SUB_CAP_BYTES} bytes"
            );
        } else {
            assert_eq!(
                provisioning,
                Err(TransportError::Rejected(ErrorCode::QuotaExceeded)),
                "one blob of the same prefix leaves less than {SUB_CAP_BYTES} bytes"
            );
        }
    }
}

/// The node is spawned with `--intro-requester-burst 20` (and 60 an hour), so
/// the limiter does not end the retry; at the default limiter (a burst of 5 per
/// prefix and target, 10 an hour) about 5 puts happen. The test re-puts by
/// hand with a new ticket after each refusal and does not go through
/// `put_until_stored`: that loop, its count and its deadline are pinned by the
/// unit tests of `linking::existing_side::existing::put_retry`.
#[tokio::test]
async fn a_provisioning_refused_as_full_is_stored_after_the_reader_confirmed_the_junk() {
    let node = NodeProcess::spawn_with(&[
        "--mailbox-admission",
        "open",
        "--max-mailboxes",
        "16",
        "--intro-requester-per-hour",
        "60",
        "--intro-requester-burst",
        "20",
    ]);
    let invitation = QueueAtNode::at(node).await;
    // One prefix holds a quarter of the queue: a single blob of the same
    // prefix is enough for the provisioning to be refused as full.
    let junk = vec![blob_of(0, JUNK_BLOB_BYTES)];
    invitation.writes(junk[0].clone()).await.unwrap();
    let provisioning = blob_of(0xEE, MAX_BLOB_BYTES);
    assert_eq!(
        invitation.writes(provisioning.clone()).await,
        Err(TransportError::Rejected(ErrorCode::QuotaExceeded))
    );

    // The reader judged the junk and confirms it: the bytes are free again.
    invitation.confirms(&names_of(&junk)).await.unwrap();

    assert_eq!(invitation.writes(provisioning.clone()).await, Ok(()));
    assert_eq!(invitation.reads().await, vec![provisioning]);
}
