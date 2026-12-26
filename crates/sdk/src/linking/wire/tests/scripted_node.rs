// SPDX-License-Identifier: AGPL-3.0-only
//! The scripted node of the linking fixtures: it serves what a test chose, the
//! way a wrong or hostile node would, and records what the devices put. Part of
//! `test_support` (see `super::accounts`).

#![allow(
    clippy::unused_async_trait_impl,
    reason = "the scripted node implements async port methods that answer at once"
)]

use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};

use libp2p_identity::PeerId;
use pigeon_crypto::{
    account::ACCOUNT_ID_LEN,
    identity_records::linking_bundle::{
        temporary::{LINKING_NONCE_BYTES, TemporaryIdentity},
        verified::VerifiedLinkingBundle,
    },
    mailbox_write_proof::BlobDigest,
};
use pigeon_platform::clock::ManualClock;
use pigeon_proto::mailbox_v1::{
    ErrorCode, IntroBlobName, IntroBlobNames, IntroTicket, LinkingBundleBytes,
    limits::{MAX_GET_BLOBS, MAX_GET_RESPONSE_BLOB_BYTES},
};
use zeroize::Zeroizing;

use crate::{
    error::TransportError,
    linking_code::LinkingCode,
    port::{LinkingConnector, LinkingNode, SendPermit},
};

/// A node that serves what a test chose, the way a wrong or hostile node
/// would, and records what the existing device puts. The bundles and the blobs
/// are the real ones; only the wire is scripted.
pub(crate) struct ScriptedConnector {
    /// The peer id the node proves on every connection.
    pub(crate) proven_peer: Vec<u8>,
    /// What `FetchLinkingBundle` answers.
    pub(crate) served: Result<LinkingBundleBytes, TransportError>,
    /// The bundle the node took by `PublishLinkingBundle`, served instead of
    /// `served` once there is one.
    published: Arc<Mutex<Option<LinkingBundleBytes>>>,
    /// The blobs that were put, in order.
    pub(crate) puts: Arc<Mutex<Vec<Vec<u8>>>>,
    /// How many tickets were reserved.
    pub(crate) reserves: Arc<Mutex<usize>>,
    /// How many `CloseLinking` requests the node received.
    closes: Arc<Mutex<usize>>,
    /// How many `ReadIntro` requests the node received.
    reads: Arc<Mutex<usize>>,
    /// When set, every `Put` of a blob fails with this error after the ticket
    /// was reserved (the blob is not stored).
    pub(crate) put_error: Option<TransportError>,
    /// What the node was asked to do to its queue and what a test told it to
    /// refuse.
    script: Arc<Script>,
    /// When set, a `Put` refused by [`ScriptedConnector::refuse_puts`] moves
    /// this clock on, by this much, as the wait before the retry does.
    pub(crate) refusal_clock: Option<(Arc<ManualClock>, std::time::Duration)>,
}

/// The requests the scripted queue saw and the refusals a test planted.
#[derive(Default)]
struct Script {
    /// The names of each `ConfirmLinkingIntro` the node received, in order,
    /// whether it was served or failed.
    confirms: Mutex<Vec<Vec<IntroBlobName>>>,
    /// How many of the next confirms fail on the stream.
    confirm_failures: Mutex<usize>,
    /// The errors the next publishes are refused with, in order.
    publish_refusals: Mutex<Vec<TransportError>>,
    /// The errors the next puts are refused with, in order.
    put_refusals: Mutex<Vec<TransportError>>,
    /// Every blob a put carried, refused or stored, in order.
    put_attempts: Mutex<Vec<Vec<u8>>>,
    /// The errors the next reads fail with, in order.
    read_errors: Mutex<Vec<TransportError>>,
    /// The errors the next `CloseLinking` requests fail with, in order; each
    /// is counted in `closes` and withdraws nothing.
    close_errors: Mutex<Vec<TransportError>>,
    /// Whether a read never answers, so its caller is dropped while it waits.
    hang_reads: AtomicBool,
    /// Whether a confirm never answers, as for `hang_reads`.
    hang_confirms: AtomicBool,
    /// Runs at the start of every read, as a user's cancel does while the
    /// read is in flight.
    on_read: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
}

/// One connection of a [`ScriptedConnector`].
pub(crate) struct ScriptedNode {
    proven_peer: Vec<u8>,
    served: Result<LinkingBundleBytes, TransportError>,
    published: Arc<Mutex<Option<LinkingBundleBytes>>>,
    puts: Arc<Mutex<Vec<Vec<u8>>>>,
    reserves: Arc<Mutex<usize>>,
    closes: Arc<Mutex<usize>>,
    reads: Arc<Mutex<usize>>,
    put_error: Option<TransportError>,
    script: Arc<Script>,
    refusal_clock: Option<(Arc<ManualClock>, std::time::Duration)>,
}

impl ScriptedConnector {
    /// A node whose peer id is `peer` and that serves `bundle`.
    pub(crate) fn serving(peer: &PeerId, bundle: &VerifiedLinkingBundle) -> Self {
        Self {
            proven_peer: peer.to_bytes(),
            served: Ok(bundle.to_wire()),
            published: Arc::new(Mutex::new(None)),
            puts: Arc::new(Mutex::new(Vec::new())),
            reserves: Arc::new(Mutex::new(0)),
            closes: Arc::new(Mutex::new(0)),
            reads: Arc::new(Mutex::new(0)),
            put_error: None,
            script: Arc::new(Script::default()),
            refusal_clock: None,
        }
    }

    /// Another connector to the same scripted node, so the existing device and
    /// the new device each hold one while they share the node's state.
    pub(crate) fn sibling(&self) -> Self {
        Self {
            proven_peer: self.proven_peer.clone(),
            served: self.served.clone(),
            published: Arc::clone(&self.published),
            puts: Arc::clone(&self.puts),
            reserves: Arc::clone(&self.reserves),
            closes: Arc::clone(&self.closes),
            reads: Arc::clone(&self.reads),
            put_error: self.put_error.clone(),
            script: Arc::clone(&self.script),
            refusal_clock: self.refusal_clock.clone(),
        }
    }

    /// How many `CloseLinking` requests the node received.
    pub(crate) fn closed(&self) -> usize {
        *self.closes.lock().expect("closes")
    }

    /// How many `ReadIntro` requests the node received.
    pub(crate) fn read_count(&self) -> usize {
        *self.reads.lock().expect("reads")
    }

    pub(crate) fn put_blobs(&self) -> Vec<Vec<u8>> {
        self.puts.lock().expect("puts").clone()
    }

    pub(crate) fn reserved(&self) -> usize {
        *self.reserves.lock().expect("reserves")
    }

    /// The names of each `ConfirmLinkingIntro` received, in order.
    pub(crate) fn confirms(&self) -> Vec<Vec<IntroBlobName>> {
        self.script.confirms.lock().expect("confirms").clone()
    }

    /// The next `count` confirms fail on the stream and delete nothing.
    pub(crate) fn fail_next_confirms(&self, count: usize) {
        *self.script.confirm_failures.lock().expect("failures") = count;
    }

    /// The next publishes are refused with `errors`, one each, in order, and
    /// store nothing.
    pub(crate) fn refuse_publishes_with(&self, errors: Vec<TransportError>) {
        *self.script.publish_refusals.lock().expect("refusals") = errors;
    }

    /// The next `count` puts are refused `QUOTA_EXCEEDED` and store nothing.
    pub(crate) fn refuse_puts(&self, count: usize) {
        let full = TransportError::Rejected(ErrorCode::QuotaExceeded);
        self.refuse_puts_with(vec![full; count]);
    }

    /// The next puts are refused with `errors`, one each, in order, and store
    /// nothing.
    pub(crate) fn refuse_puts_with(&self, errors: Vec<TransportError>) {
        *self.script.put_refusals.lock().expect("refusals") = errors;
    }

    /// The next `count` reads fail on the stream.
    pub(crate) fn fail_next_reads(&self, count: usize) {
        let stream = TransportError::request(std::io::Error::other("injected stream failure"));
        self.fail_reads_with(vec![stream; count]);
    }

    /// The next reads fail with `errors`, one each, in order.
    pub(crate) fn fail_reads_with(&self, errors: Vec<TransportError>) {
        *self.script.read_errors.lock().expect("errors") = errors;
    }

    /// The next `CloseLinking` requests fail with `errors`, one each, in
    /// order, and withdraw nothing.
    pub(crate) fn fail_closes_with(&self, errors: Vec<TransportError>) {
        *self.script.close_errors.lock().expect("errors") = errors;
    }

    /// Every read from now on never answers.
    pub(crate) fn hang_reads(&self) {
        self.script.hang_reads.store(true, Ordering::SeqCst);
    }

    /// Every confirm from now on never answers.
    pub(crate) fn hang_confirms(&self) {
        self.script.hang_confirms.store(true, Ordering::SeqCst);
    }

    /// Runs `hook` at the start of every read.
    pub(crate) fn on_read(&self, hook: impl Fn() + Send + Sync + 'static) {
        *self.script.on_read.lock().expect("hook") = Some(Arc::new(hook));
    }

    /// Every blob a put carried, refused or stored.
    pub(crate) fn put_attempts(&self) -> Vec<Vec<u8>> {
        self.script.put_attempts.lock().expect("attempts").clone()
    }

    /// The blobs left in the queue.
    pub(crate) fn queued(&self) -> usize {
        self.puts.lock().expect("puts").len()
    }
}

impl LinkingConnector for ScriptedConnector {
    type Node = ScriptedNode;

    async fn connect_linking(
        &self,
        _network: &crate::NetworkId,
        _address: &str,
    ) -> Result<ScriptedNode, TransportError> {
        Ok(ScriptedNode {
            proven_peer: self.proven_peer.clone(),
            served: self.served.clone(),
            published: Arc::clone(&self.published),
            puts: Arc::clone(&self.puts),
            reserves: Arc::clone(&self.reserves),
            closes: Arc::clone(&self.closes),
            reads: Arc::clone(&self.reads),
            put_error: self.put_error.clone(),
            script: Arc::clone(&self.script),
            refusal_clock: self.refusal_clock.clone(),
        })
    }
}

impl LinkingNode for ScriptedNode {
    fn node_peer_id(&self) -> Vec<u8> {
        self.proven_peer.clone()
    }

    async fn publish_linking_bundle(
        &mut self,
        bundle: &VerifiedLinkingBundle,
    ) -> Result<(), TransportError> {
        let mut refusals = self.script.publish_refusals.lock().expect("refusals");
        if !refusals.is_empty() {
            return Err(refusals.remove(0));
        }
        *self.published.lock().expect("published") = Some(bundle.to_wire());
        Ok(())
    }

    async fn fetch_linking_bundle(
        &mut self,
        _account_id: &[u8; ACCOUNT_ID_LEN],
    ) -> Result<LinkingBundleBytes, TransportError> {
        match self.published.lock().expect("published").clone() {
            Some(bundle) => Ok(bundle),
            None => self.served.clone(),
        }
    }

    async fn close_linking(&mut self, _identity: &TemporaryIdentity) -> Result<(), TransportError> {
        *self.closes.lock().expect("closes") += 1;
        let mut errors = self.script.close_errors.lock().expect("errors");
        if errors.is_empty() {
            return Ok(());
        }
        Err(errors.remove(0))
    }

    async fn reserve_linking_intro(
        &mut self,
        _bundle: &VerifiedLinkingBundle,
        _permit: SendPermit<'_>,
    ) -> Result<IntroTicket, TransportError> {
        *self.reserves.lock().expect("reserves") += 1;
        Ok(IntroTicket::new([7; 32]))
    }

    async fn put_linking_intro(
        &mut self,
        _bundle: &VerifiedLinkingBundle,
        _ticket: IntroTicket,
        blob: Vec<u8>,
        _permit: SendPermit<'_>,
    ) -> Result<(), TransportError> {
        self.script
            .put_attempts
            .lock()
            .expect("attempts")
            .push(blob.clone());
        if let Some(error) = &self.put_error {
            return Err(error.clone());
        }
        {
            let mut refusals = self.script.put_refusals.lock().expect("refusals");
            if !refusals.is_empty() {
                if let Some((clock, wait)) = &self.refusal_clock {
                    clock.advance(*wait);
                }
                return Err(refusals.remove(0));
            }
        }
        self.puts.lock().expect("puts").push(blob);
        Ok(())
    }

    async fn read_linking_intro(
        &mut self,
        _identity: &TemporaryIdentity,
    ) -> Result<Vec<Vec<u8>>, TransportError> {
        *self.reads.lock().expect("reads") += 1;
        let hook = self.script.on_read.lock().expect("hook").clone();
        if let Some(hook) = hook {
            hook();
        }
        if self.script.hang_reads.load(Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
        {
            let mut errors = self.script.read_errors.lock().expect("errors");
            if !errors.is_empty() {
                return Err(errors.remove(0));
            }
        }
        // The window of a real node (ADR 0025 section 2.6.8): the oldest
        // blobs, ending at 64 of them or before the blob that would take the
        // bytes past 1 MiB.
        let queue = self.puts.lock().expect("puts");
        let mut window = Vec::new();
        let mut bytes = 0_usize;
        for blob in queue.iter() {
            if window.len() >= MAX_GET_BLOBS || bytes + blob.len() > MAX_GET_RESPONSE_BLOB_BYTES {
                break;
            }
            bytes += blob.len();
            window.push(blob.clone());
        }
        Ok(window)
    }

    async fn confirm_linking_intro(
        &mut self,
        _identity: &TemporaryIdentity,
        names: &IntroBlobNames,
    ) -> Result<(), TransportError> {
        if self.script.hang_confirms.load(Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
        self.script
            .confirms
            .lock()
            .expect("confirms")
            .push(names.as_slice().to_vec());
        {
            let mut failures = self.script.confirm_failures.lock().expect("failures");
            if *failures > 0 {
                *failures -= 1;
                return Err(TransportError::request(std::io::Error::other(
                    "injected stream failure",
                )));
            }
        }
        // Deletes every blob of the queue whose name is listed, as the node
        // does (two identical blobs share a name). The name is computed here,
        // not by the code under test.
        self.puts.lock().expect("puts").retain(|blob| {
            let name = IntroBlobName::new(*BlobDigest::of(blob).as_bytes());
            !names.as_slice().contains(&name)
        });
        Ok(())
    }
}

/// The peer id of the scripted node.
const NODE_PEER_ID: &str = "12D3KooWD3eckifWpRn9wQpMG9R9hX3sD158z7EqHWmweQAJU5SA";

/// A node address with the peer id of the scripted node, and that peer id.
pub(crate) fn node_address() -> (String, PeerId) {
    let peer = NODE_PEER_ID.parse().expect("a peer id");
    (format!("/ip4/127.0.0.1/tcp/4001/p2p/{peer}"), peer)
}

/// The text of the code that names `bundle` at `address`, with `nonce`.
pub(crate) fn code_text(
    address: &str,
    bundle: &VerifiedLinkingBundle,
    nonce: [u8; LINKING_NONCE_BYTES],
) -> Zeroizing<String> {
    LinkingCode::new_crypto(address, bundle.temporary_id(), bundle.fingerprint(), nonce)
        .expect("code")
        .to_text()
}
