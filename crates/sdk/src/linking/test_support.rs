// SPDX-License-Identifier: AGPL-3.0-only
//! Real devices for the unit tests of the existing device's side: a real seed,
//! account, device key and signed records on the existing device; a real
//! temporary identity and signed bundle on the new device; real libsignal
//! sessions between them. No doubles.

#![allow(
    clippy::unused_async_trait_impl,
    reason = "the scripted node implements async port methods that answer at once"
)]

use std::{
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::SystemTime,
};

use pigeon_core::{
    account::Account,
    envelope::{Envelope, TEMPORARY_SENDER_CLAIM},
    frame::{self, FRAME_OVERHEAD_BYTES, FRAME_VERSION, FrameLayout},
    registration::network_ids,
};
use pigeon_crypto::{
    account::claim::ClaimedPqKeyHash,
    clock::Clock,
    device_auth::{DeviceAuthKey, DeviceAuthPublicKey},
    identity_records::{
        AccountKeys, RecordSigner,
        device_list::{DeviceSet, VerifiedDeviceList},
        identity_doc::VerifiedIdentityDoc,
        linking_bundle::{
            target::VerifiedLinkingTarget,
            temporary::{TemporaryIdentity, sign_linking_bundle},
            verified::VerifiedLinkingBundle,
        },
    },
    mailbox_write_key::{MailboxWriteKey, MailboxWritePublicKey},
    registration_id::RegistrationId,
    secret_payload::SecretPayload,
    session::{
        linking::{
            initiator::ProvisioningSession,
            plaintext::ProvisioningPlaintext,
            responder::{BoundProvisioning, UnboundProvisioning},
        },
        peer::SessionPeer,
    },
    write_grant::{ReceivedWriteGrant, WriteGrant},
};
use pigeon_platform::clock::ManualClock;
use pigeon_proto::{identity_records::NetworkId, mailbox_id::MailboxId};

use zeroize::Zeroizing;

use super::{
    payload::{CarriedGrant, GrantSender},
    provisioning::OwnDevice,
};

/// The seed of the existing device's account.
pub(super) const SEED: &[u8; 64] =
    b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";

/// A clock the tests move by hand, starting at the real time (the records and
/// bundles are signed with the time of the clock they are made with).
pub(super) fn manual_clock() -> Arc<ManualClock> {
    Arc::new(ManualClock::at(SystemTime::now()))
}

/// The existing device: account (which holds the seed), device key and the records it signed.
pub(crate) struct Existing {
    /// The seed text of the account, for [`Existing::profile`]; test data only.
    seed_text: [u8; 64],
    pub(crate) account: Account,
    /// The same account as the handle that the SDK operations take.
    pub(crate) handle: crate::DeviceAccount,
    pub(crate) device_key: DeviceAuthKey,
    pub(crate) identity_doc: Vec<u8>,
    pub(crate) device_list: Vec<u8>,
    pub(crate) verified_list: VerifiedDeviceList,
    pub(crate) doc: VerifiedIdentityDoc,
}

impl Existing {
    pub(crate) fn new(clock: &dyn Clock) -> Self {
        Self::with_seed(SEED, clock)
    }

    /// An existing device of the account of `seed_bytes`, whose `IdentityDoc`
    /// lists the one network `public`.
    pub(crate) fn with_seed(seed_bytes: &[u8; 64], clock: &dyn Clock) -> Self {
        Self::listing_networks(seed_bytes, &[b"public".to_vec()], clock)
    }

    /// An existing device of the account of `seed_bytes`, whose `IdentityDoc`
    /// lists exactly `listed` (at most 64 networks).
    pub(crate) fn listing_networks(
        seed_bytes: &[u8; 64],
        listed: &[Vec<u8>],
        clock: &dyn Clock,
    ) -> Self {
        let registration_id = RegistrationId::generate();
        let account = Account::from_seed_bytes(seed_bytes, registration_id).expect("account");
        let handle =
            crate::DeviceAccount::from_seed_bytes(seed_bytes, registration_id).expect("handle");
        let device_key = DeviceAuthKey::generate_for_tests().expect("device key");
        let networks = network_ids(listed).expect("networks");
        let records = crate::test_signing::first_records(&account, &device_key, networks, clock)
            .expect("records");
        let doc = VerifiedIdentityDoc::verify(
            &records.identity_doc,
            &account.account_id().expect("account id"),
            None,
            None,
        )
        .expect("identity doc");
        let verified_list =
            VerifiedDeviceList::verify(&records.device_list, doc.keys(), None).expect("list");
        Self {
            seed_text: *seed_bytes,
            account,
            handle,
            device_key,
            identity_doc: records.identity_doc,
            device_list: records.device_list,
            verified_list,
            doc,
        }
    }

    /// The first list of the account as the form step four holds it: the
    /// verified list with the bytes it verified from.
    pub(crate) fn held_list(&self) -> pigeon_core::own_list::VerifiedOwnList {
        pigeon_core::own_list::VerifiedOwnList::verify(self.device_list.clone(), self.doc.keys())
            .expect("the first list verifies")
    }

    /// A real profile of this device's account (device id 1), made with
    /// Argon2id at its production cost inside the slot of the memory budget:
    /// the profile `send` runs its removed-state refusal on (ADR 0027 section
    /// 2.4). Keep the folder for as long as the profile is used.
    pub(crate) fn profile(&self) -> (tempfile::TempDir, crate::profile::Profile) {
        const PASSWORD: &[u8] = b"linking unit test profile password";
        let directory = tempfile::tempdir().expect("profile directory");
        let profile = crate::profile::Profile::open_or_create(
            &directory.path().join("profile.db"),
            PASSWORD,
            &self.seed_text,
        )
        .expect("profile");
        (directory, profile)
    }

    /// A `DeviceList` of this account, signed by its keys, that lists
    /// `listed` under the id of this device (and so not this device's key), at
    /// `version`.
    pub(crate) fn device_list_listing(&self, listed: &DeviceAuthKey, version: u64) -> Vec<u8> {
        let mut devices = DeviceSet::new();
        devices
            .add(
                self.account.device_id(),
                listed.public_key().expect("public key"),
            )
            .expect("added");
        self.signed_list(version, &devices)
    }

    /// A `DeviceList` of this account that lists this device's key and then
    /// revokes it, at `version`.
    pub(crate) fn device_list_revoking_this_device(&self, version: u64) -> Vec<u8> {
        let mut devices = DeviceSet::new();
        let key = self.device_key.public_key().expect("public key");
        devices.add(self.account.device_id(), key).expect("added");
        devices.revoke(&key).expect("revoked");
        self.signed_list(version, &devices)
    }

    /// A `DeviceList` of this account, signed by its keys, in which this
    /// device's key and a fresh one both claim this device's id: the larger
    /// key holds the id and the smaller is on standby. Returns the list and
    /// the key on standby.
    pub(crate) fn device_list_with_a_standby_key(
        &self,
        version: u64,
    ) -> (Vec<u8>, DeviceAuthPublicKey) {
        let own = self.device_key.public_key().expect("public key");
        let other = DeviceAuthKey::generate_for_tests()
            .expect("device key")
            .public_key()
            .expect("public key");
        let mut first = DeviceSet::new();
        first.add(self.account.device_id(), own).expect("added");
        let mut second = DeviceSet::new();
        second.add(self.account.device_id(), other).expect("added");
        let merged = first.merge(&second).expect("merged");
        let standby = if own.serialize() < other.serialize() {
            own
        } else {
            other
        };
        (self.signed_list(version, &merged), standby)
    }

    /// A `DeviceList` of this account, signed by its keys, at `version`.
    pub(crate) fn signed_list(&self, version: u64, devices: &DeviceSet) -> Vec<u8> {
        let identity = self.account.identity().expect("identity");
        let identity_pq = self.account.identity_pq().expect("identity pq");
        crate::test_signing::device_list(
            &RecordSigner::new(&identity, &identity_pq).unwrap(),
            version,
            devices,
        )
        .expect("signed")
    }

    pub(crate) fn own(&self) -> OwnDevice<'_> {
        OwnDevice {
            account: &self.handle,
            device_key: &self.device_key,
            identity_doc: &self.identity_doc,
            device_list: &self.device_list,
            verified_device_list: &self.verified_list,
        }
    }
}

/// The new device: its temporary identity and the bundle signed at a chosen
/// time.
pub(super) struct NewDevice {
    pub(super) identity: TemporaryIdentity,
    pub(super) bundle: VerifiedLinkingBundle,
}

impl NewDevice {
    pub(super) fn new(clock: &dyn Clock, created_at_ms: u64) -> Self {
        let identity = TemporaryIdentity::generate(clock).expect("temporary identity");
        let bundle = sign_linking_bundle(&identity, created_at_ms).expect("bundle");
        Self { identity, bundle }
    }

    pub(super) fn target(&self) -> VerifiedLinkingTarget {
        VerifiedLinkingTarget::from_verified_bundle(&self.bundle).expect("target")
    }

    /// N1 and N2 for a blob the existing device put: decrypts, binds and
    /// returns the bound provisioning, whose frame holds the records and the
    /// payload.
    pub(super) fn receive(
        &self,
        existing: &Existing,
        blob: &[u8],
        clock: Arc<dyn Clock>,
    ) -> BoundProvisioning {
        let envelope = Envelope::decode(blob).expect("envelope");
        let unbound = UnboundProvisioning::open(
            &self.identity,
            &envelope.sender_identity,
            &envelope.sender_claim,
            existing.account.device_id(),
            &envelope.ciphertext,
            clock,
        )
        .expect("opens");
        let binding = frame::binding(unbound.untrusted_frame()).expect("binding field");
        let initiator = existing
            .verified_list
            .active_device(existing.account.device_id())
            .expect("active");
        let peer = SessionPeer::new(existing.doc.keys(), &initiator).expect("peer");
        unbound.bind(&peer, &binding).expect("binds")
    }
}

/// The payload of a received frame.
pub(super) fn payload_of(frame_bytes: &[u8]) -> &[u8] {
    FrameLayout::locate(frame_bytes)
        .expect("frame")
        .payload(frame_bytes)
}

/// A fresh test scalar. Any 32 bytes are a key of a grant record (libsignal
/// clamps them when it reads them), and a received key has no constructor from
/// bytes (SL-ACCEPT864), so a test holds one the way the product does: by reading
/// a record.
///
/// Deterministic and distinct per call: a fixed pattern with a process-wide
/// counter in bytes 8 to 15, which the clamping (bytes 0 and 31) leaves alone.
/// A test key needs no randomness, and a draw from the system generator in test
/// code would look like a key made outside `pigeon-crypto`.
pub(crate) fn fresh_scalar() -> [u8; 32] {
    static DRAWN: AtomicU64 = AtomicU64::new(1);
    let count = DRAWN.fetch_add(1, Ordering::Relaxed);
    let mut scalar = [0u8; 32];
    for (index, byte) in (0u8..).zip(scalar.iter_mut()) {
        *byte = 0xA5 ^ index;
    }
    scalar[8..16].copy_from_slice(&count.to_le_bytes());
    scalar
}

/// The grant record of ADR 0021 section 2.5, composed by hand.
pub(crate) fn grant_record(
    network: &[u8],
    mailbox: &MailboxId,
    scalar: &[u8; 32],
    version: u64,
) -> Vec<u8> {
    let mut record = vec![1, u8::try_from(network.len()).expect("network length")];
    record.extend_from_slice(network);
    record.extend_from_slice(mailbox.as_bytes());
    record.extend_from_slice(scalar);
    record.extend_from_slice(&version.to_be_bytes());
    record
}

/// A write grant as this account holds one: read from its record.
pub(crate) fn received_write_grant_of(
    network: &[u8],
    mailbox: &MailboxId,
    scalar: &[u8; 32],
    version: u64,
) -> ReceivedWriteGrant {
    WriteGrant::parse(&grant_record(network, mailbox, scalar, version)).expect("a good record")
}

/// A grant this account received for `network`, with a fresh write key.
pub(crate) fn received_write_grant(network: &[u8]) -> ReceivedWriteGrant {
    received_write_grant_of(
        network,
        &MailboxId::new([network[0]; 32]),
        &fresh_scalar(),
        1,
    )
}

/// The public half of `scalar`, as the registration of its mailbox lists it.
pub(crate) fn public_half_of(scalar: &[u8; 32]) -> MailboxWritePublicKey {
    received_write_grant_of(b"any", &MailboxId::new([0; 32]), scalar, 1)
        .write_key()
        .public_key()
        .expect("public half")
}

/// A grant from `sender_byte`'s device for `network`, with a fresh write key:
/// what the store of the existing device lists.
pub(super) fn grant(sender_byte: u8, network: &[u8]) -> CarriedGrant {
    CarriedGrant::received(
        GrantSender::from_parts([sender_byte; 32], [sender_byte ^ 0xFF; 32]),
        received_write_grant_of(
            network,
            &MailboxId::new([sender_byte; 32]),
            &fresh_scalar(),
            1,
        ),
    )
}

use std::sync::Mutex;

use libp2p::PeerId;
use pigeon_crypto::{
    account::ACCOUNT_ID_LEN, identity_records::linking_bundle::temporary::LINKING_NONCE_BYTES,
    mailbox_write_proof::BlobDigest,
};
use pigeon_proto::mailbox_v1::{
    ErrorCode, IntroBlobName, IntroBlobNames, IntroTicket, LinkingBundleBytes,
    limits::{MAX_GET_BLOBS, MAX_GET_RESPONSE_BLOB_BYTES},
};

use crate::{
    error::TransportError,
    linking_code::LinkingCode,
    port::{LinkingConnector, LinkingNode},
};

/// A node that serves what a test chose, the way a wrong or hostile node
/// would, and records what the existing device puts. The bundles and the blobs
/// are the real ones; only the wire is scripted.
pub(super) struct ScriptedConnector {
    /// The peer id the node proves on every connection.
    pub(super) proven_peer: Vec<u8>,
    /// What `FetchLinkingBundle` answers.
    pub(super) served: Result<LinkingBundleBytes, TransportError>,
    /// The bundle the node took by `PublishLinkingBundle`, served instead of
    /// `served` once there is one.
    published: Arc<Mutex<Option<LinkingBundleBytes>>>,
    /// The blobs that were put, in order.
    pub(super) puts: Arc<Mutex<Vec<Vec<u8>>>>,
    /// How many tickets were reserved.
    pub(super) reserves: Arc<Mutex<usize>>,
    /// How many `CloseLinking` requests the node received.
    closes: Arc<Mutex<usize>>,
    /// How many `ReadIntro` requests the node received.
    reads: Arc<Mutex<usize>>,
    /// When set, every `Put` of a blob fails with this error after the ticket
    /// was reserved (the blob is not stored).
    pub(super) put_error: Option<TransportError>,
    /// What the node was asked to do to its queue and what a test told it to
    /// refuse.
    script: Arc<Script>,
    /// When set, a `Put` refused by [`ScriptedConnector::refuse_puts`] moves
    /// this clock on, by this much, as the wait before the retry does.
    pub(super) refusal_clock: Option<(Arc<ManualClock>, std::time::Duration)>,
}

/// The requests the scripted queue saw and the refusals a test planted.
#[derive(Default)]
struct Script {
    /// The names of each `ConfirmLinkingIntro` the node received, in order,
    /// whether it was served or failed.
    confirms: Mutex<Vec<Vec<IntroBlobName>>>,
    /// How many of the next confirms fail on the stream.
    confirm_failures: Mutex<usize>,
    /// The errors the next puts are refused with, in order.
    put_refusals: Mutex<Vec<TransportError>>,
    /// Every blob a put carried, refused or stored, in order.
    put_attempts: Mutex<Vec<Vec<u8>>>,
    /// The errors the next reads fail with, in order.
    read_errors: Mutex<Vec<TransportError>>,
    /// Runs at the start of every read, as a user's cancel does while the
    /// read is in flight.
    on_read: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
}

/// One connection of a [`ScriptedConnector`].
pub(super) struct ScriptedNode {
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
    pub(super) fn serving(peer: &PeerId, bundle: &VerifiedLinkingBundle) -> Self {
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
    pub(super) fn sibling(&self) -> Self {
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
    pub(super) fn closed(&self) -> usize {
        *self.closes.lock().expect("closes")
    }

    /// How many `ReadIntro` requests the node received.
    pub(super) fn read_count(&self) -> usize {
        *self.reads.lock().expect("reads")
    }

    pub(super) fn put_blobs(&self) -> Vec<Vec<u8>> {
        self.puts.lock().expect("puts").clone()
    }

    pub(super) fn reserved(&self) -> usize {
        *self.reserves.lock().expect("reserves")
    }

    /// The names of each `ConfirmLinkingIntro` received, in order.
    pub(super) fn confirms(&self) -> Vec<Vec<IntroBlobName>> {
        self.script.confirms.lock().expect("confirms").clone()
    }

    /// The next `count` confirms fail on the stream and delete nothing.
    pub(super) fn fail_next_confirms(&self, count: usize) {
        *self.script.confirm_failures.lock().expect("failures") = count;
    }

    /// The next `count` puts are refused `QUOTA_EXCEEDED` and store nothing.
    pub(super) fn refuse_puts(&self, count: usize) {
        let full = TransportError::Rejected(ErrorCode::QuotaExceeded);
        self.refuse_puts_with(vec![full; count]);
    }

    /// The next puts are refused with `errors`, one each, in order, and store
    /// nothing.
    pub(super) fn refuse_puts_with(&self, errors: Vec<TransportError>) {
        *self.script.put_refusals.lock().expect("refusals") = errors;
    }

    /// The next `count` reads fail on the stream.
    pub(super) fn fail_next_reads(&self, count: usize) {
        let stream = TransportError::Request("injected stream failure".to_owned());
        self.fail_reads_with(vec![stream; count]);
    }

    /// The next reads fail with `errors`, one each, in order.
    pub(super) fn fail_reads_with(&self, errors: Vec<TransportError>) {
        *self.script.read_errors.lock().expect("errors") = errors;
    }

    /// Runs `hook` at the start of every read.
    pub(super) fn on_read(&self, hook: impl Fn() + Send + Sync + 'static) {
        *self.script.on_read.lock().expect("hook") = Some(Arc::new(hook));
    }

    /// Every blob a put carried, refused or stored.
    pub(super) fn put_attempts(&self) -> Vec<Vec<u8>> {
        self.script.put_attempts.lock().expect("attempts").clone()
    }

    /// The blobs left in the queue.
    pub(super) fn queued(&self) -> usize {
        self.puts.lock().expect("puts").len()
    }
}

impl LinkingConnector for ScriptedConnector {
    type Node = ScriptedNode;

    async fn connect_linking(&self, _address: &str) -> Result<ScriptedNode, TransportError> {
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
        Ok(())
    }

    async fn reserve_linking_intro(
        &mut self,
        _bundle: &VerifiedLinkingBundle,
        _permit: crate::port::SendPermit<'_>,
    ) -> Result<IntroTicket, TransportError> {
        *self.reserves.lock().expect("reserves") += 1;
        Ok(IntroTicket::new([7; 32]))
    }

    async fn put_linking_intro(
        &mut self,
        _bundle: &VerifiedLinkingBundle,
        _ticket: IntroTicket,
        blob: Vec<u8>,
        _permit: crate::port::SendPermit<'_>,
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
        self.script
            .confirms
            .lock()
            .expect("confirms")
            .push(names.as_slice().to_vec());
        {
            let mut failures = self.script.confirm_failures.lock().expect("failures");
            if *failures > 0 {
                *failures -= 1;
                return Err(TransportError::Request(
                    "injected stream failure".to_owned(),
                ));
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

/// A node address with a fresh peer id, and that peer id.
pub(super) fn node_address() -> (String, PeerId) {
    let peer = PeerId::random();
    (format!("/ip4/127.0.0.1/tcp/4001/p2p/{peer}"), peer)
}

/// The text of the code that names `bundle` at `address`, with `nonce`.
pub(super) fn code_text(
    address: &str,
    bundle: &VerifiedLinkingBundle,
    nonce: [u8; LINKING_NONCE_BYTES],
) -> Zeroizing<String> {
    LinkingCode::new(address, bundle.temporary_id(), bundle.fingerprint(), nonce)
        .expect("code")
        .to_text()
}

/// Milliseconds since the epoch on `clock`.
pub(super) fn millis_now(clock: &dyn Clock) -> u64 {
    u64::try_from(
        clock
            .now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .expect("after the epoch")
            .as_millis(),
    )
    .expect("fits")
}

/// Provisions `new` from `existing` with `grants`, the way `send` does, and
/// returns the blob and the bound provisioning at the new device.
pub(super) fn provision(
    existing: &Existing,
    new: &NewDevice,
    nonce: &[u8; LINKING_NONCE_BYTES],
    grants: Vec<CarriedGrant>,
    clock: &Arc<ManualClock>,
) -> (super::provisioning::Sealed, BoundProvisioning) {
    provision_with_correspondents(existing, new, nonce, (grants, Vec::new()), clock)
}

/// As [`provision`], with the accepted `correspondents` the plan carries as far
/// as they fit.
pub(super) fn provision_with_correspondents(
    existing: &Existing,
    new: &NewDevice,
    nonce: &[u8; LINKING_NONCE_BYTES],
    (grants, correspondents): (Vec<CarriedGrant>, Vec<[u8; 32]>),
    clock: &Arc<ManualClock>,
) -> (super::provisioning::Sealed, BoundProvisioning) {
    let sealed = seal_only(existing, new, nonce, (grants, correspondents), clock);
    let bound = new.receive(existing, &sealed.blob, Arc::clone(clock) as Arc<dyn Clock>);
    (sealed, bound)
}

/// As [`provision_with_correspondents`], without binding the blob at the new
/// device: a test that hands the blob to the code under test needs it unopened,
/// because the temporary identity refuses a provisioning it already bound
/// (ADR 0011 section 2.6, "Replay and delivery order"; ADR 0025).
pub(super) fn seal_only(
    existing: &Existing,
    new: &NewDevice,
    nonce: &[u8; LINKING_NONCE_BYTES],
    (grants, correspondents): (Vec<CarriedGrant>, Vec<[u8; 32]>),
    clock: &Arc<ManualClock>,
) -> super::provisioning::Sealed {
    super::provisioning::seal_provisioning(
        &existing.own(),
        &new.target(),
        nonce,
        grants,
        correspondents,
        Arc::clone(clock) as Arc<dyn Clock>,
    )
    .expect("sealed")
}

/// The strict reader on the payload of `bound`, for the account that sent it
/// (the account of the initiator the binding verified for, as N2 knows it).
pub(super) fn parse_bound(
    bound: &BoundProvisioning,
) -> Result<super::payload::ProvisioningPayload<'_>, super::payload::PayloadError> {
    super::payload::parse_payload(payload_of(bound.frame()), bound.initiator().account_id())
}

/// 255-byte network ids make the longest entries (393 bytes); `index` keeps
/// them distinct.
pub(super) fn long_network(index: u32) -> Vec<u8> {
    let mut network = vec![b'n'; 255];
    network[..4].copy_from_slice(&index.to_be_bytes());
    network
}

/// The 64 networks of a full account (the most an `IdentityDoc` lists), each
/// with the longest id so that a grant takes the longest entry.
pub(super) fn full_account_networks() -> Vec<Vec<u8>> {
    (0..64_u32).map(long_network).collect()
}

/// `count` grants of other devices of the account spread over `listed`, in
/// the order of the payload before any own grant: the account part of their
/// sender is all zeros, which sorts before any real account.
pub(super) fn early_grants(count: usize, listed: &[Vec<u8>]) -> Vec<CarriedGrant> {
    (0..count)
        .map(|index| {
            let device = u8::try_from(index / listed.len()).expect("at most 256 devices");
            CarriedGrant::received(
                GrantSender::from_parts([0; 32], [device; 32]),
                received_write_grant_of(
                    &listed[index % listed.len()],
                    &MailboxId::new([device; 32]),
                    &fresh_scalar(),
                    1,
                ),
            )
        })
        .collect()
}

/// The payload a new device reads from a real sealed provisioning of `grants`,
/// for a test outside `linking`: the bytes that crossed the session.
pub(crate) fn provisioned_payload(grants: Vec<CarriedGrant>) -> Vec<u8> {
    let clock = manual_clock();
    let existing = Existing::new(clock.as_ref());
    let new = NewDevice::new(clock.as_ref(), 0);
    let (_sealed, bound) = provision(&existing, &new, &[5; LINKING_NONCE_BYTES], grants, &clock);
    payload_of(bound.frame()).to_vec()
}

/// Seals as a sender that does not filter its grants by the networks of its
/// `IdentityDoc` would, or that sends a record the product would not (the
/// product path is [`provision`]): `listed` are the networks the plan keeps,
/// whatever the own `IdentityDoc` lists.
pub(super) fn provision_unchecked(
    existing: &Existing,
    new: &NewDevice,
    nonce: &[u8; LINKING_NONCE_BYTES],
    grants: Vec<CarriedGrant>,
    listed: &[NetworkId],
    clock: &Arc<ManualClock>,
) -> super::provisioning::Sealed {
    super::provisioning::seal_for_networks_unchecked(
        &existing.own(),
        &new.target(),
        nonce,
        grants,
        Vec::new(),
        Arc::clone(clock) as Arc<dyn Clock>,
        listed,
    )
    .expect("sealed")
}

/// Seals `payload`, whatever it holds, as the provisioning of `existing` to
/// `new`: the frame, the binding and the session are the real ones; only the
/// payload bytes are the test's, so a test can break one rule of N3 at a time.
/// Returns the blob and the session, in state "one message sent".
pub(super) fn seal_payload_bytes(
    existing: &Existing,
    new: &NewDevice,
    payload: &[u8],
    clock: &Arc<ManualClock>,
) -> (Vec<u8>, ProvisioningSession) {
    seal_payload_with_binding(existing, new, payload, clock, |_| {})
}

/// As [`seal_payload_bytes`], but `tamper` may change the CB1 binding bytes
/// that go into the frame (the session and its message stay real), so a test
/// can show that a binding which does not verify for the responder is refused.
pub(super) fn seal_payload_with_binding(
    existing: &Existing,
    new: &NewDevice,
    payload: &[u8],
    clock: &Arc<ManualClock>,
    tamper: impl FnOnce(&mut Vec<u8>),
) -> (Vec<u8>, ProvisioningSession) {
    let own_keys = existing.account.keys().expect("own keys");
    seal_frame_as(existing, own_keys, new, payload, clock, tamper)
}

/// As [`seal_payload_bytes`], by a sender whose records name `sender_keys`:
/// the identity key of `existing` with any PQ key. The session's own account
/// and the header claim follow `sender_keys`; the frame carries the records of
/// `existing` as they are, so a test sets them to the records of those keys.
pub(super) fn seal_payload_as(
    existing: &Existing,
    sender_keys: &AccountKeys,
    new: &NewDevice,
    payload: &[u8],
    clock: &Arc<ManualClock>,
) -> Vec<u8> {
    seal_frame_as(existing, sender_keys, new, payload, clock, |_| {}).0
}

fn seal_frame_as(
    existing: &Existing,
    own_keys: &AccountKeys,
    new: &NewDevice,
    payload: &[u8],
    clock: &Arc<ManualClock>,
    tamper: impl FnOnce(&mut Vec<u8>),
) -> (Vec<u8>, ProvisioningSession) {
    let identity = existing.account.identity().expect("identity");
    let mut session = ProvisioningSession::start(
        &identity,
        own_keys,
        existing.account.device_id(),
        existing.account.registration_id(),
        &new.target(),
        Arc::clone(clock) as Arc<dyn Clock>,
    )
    .expect("session");
    let pending = session
        .bind(&existing.device_key, &existing.verified_list)
        .expect("bind");
    let fixed = FRAME_OVERHEAD_BYTES + existing.identity_doc.len() + existing.device_list.len();
    let mut plaintext = ProvisioningPlaintext::new(fixed + payload.len()).expect("plaintext");
    plaintext
        .extend_from_slice(&[FRAME_VERSION])
        .expect("version");
    let mut binding = pending.binding().as_bytes().to_vec();
    tamper(&mut binding);
    plaintext.extend_from_slice(&binding).expect("binding");
    for record in [&existing.identity_doc, &existing.device_list] {
        let length = u32::try_from(record.len()).expect("record length");
        plaintext
            .extend_from_slice(&length.to_be_bytes())
            .expect("length");
        plaintext.extend_from_slice(record).expect("record");
    }
    plaintext.extend_from_slice(payload).expect("payload");
    let ciphertext = pending.seal(plaintext).expect("sealed");
    let envelope = Envelope {
        sender_identity: *own_keys.identity_public_key(),
        sender_claim: ClaimedPqKeyHash::from_bytes(*own_keys.pq_key_hash().as_bytes()),
        sender_device: existing.account.device_id(),
        ciphertext,
    };
    (envelope.encode(), session)
}

/// A payload as the writer of PS-682 would write it for `seed`, `nonce`, a
/// total of `total` grants, no entry in the message and no correspondent.
pub(super) fn bare_payload(
    seed: &[u8; 64],
    nonce: &[u8; LINKING_NONCE_BYTES],
    total: u32,
) -> Vec<u8> {
    let mut bytes = vec![1];
    bytes.extend_from_slice(seed);
    bytes.extend_from_slice(nonce);
    bytes.extend_from_slice(&total.to_be_bytes());
    bytes.extend_from_slice(&0_u16.to_be_bytes());
    // The empty accepted correspondents section.
    bytes.extend_from_slice(&0_u16.to_be_bytes());
    bytes
}

/// What `payload` becomes after one reply sealed by a real new device and
/// opened by a real existing device on a real provisioning session.
pub(super) fn through_a_session(payload: &SecretPayload, clock: &Arc<ManualClock>) -> Vec<u8> {
    let existing = Existing::new(clock.as_ref());
    let new = NewDevice::new(clock.as_ref(), millis_now(clock.as_ref()));
    let (mut sealed, mut bound) =
        provision(&existing, &new, &[1; LINKING_NONCE_BYTES], vec![], clock);
    let ciphertext = bound
        .seal_reply(&existing.verified_list, payload)
        .expect("sealed");
    sealed
        .session
        .open_reply(&ciphertext)
        .expect("opens")
        .to_vec()
}

/// The monotonic clock the tests move by hand: the platform double, which never
/// moves on its own and is independent of the wall clock, as the real one is. A
/// test keeps an `Arc` of it and hands a clone of the `Arc` to the code under
/// test as an `Arc<dyn MonotonicClock>` (PS-765: no clock is written in this
/// crate, the trait is sealed).
pub(crate) use pigeon_platform::monotonic::ManualMonotonicClock as ManualMonotonic;

/// A write grant for `network` with a fresh write key.
pub(super) fn write_grant(network: &[u8]) -> WriteGrant {
    let key = MailboxWriteKey::generate_for_tests().expect("write key");
    WriteGrant::new(
        NetworkId::new(network.to_vec()).expect("network id"),
        MailboxId::new([network[0]; 32]),
        &key,
        1,
    )
}

/// The blob a new device puts for a reply `ciphertext`: the clear header names
/// its temporary identity key, the all-zero claim and device 1 (ADR 0025
/// section 2.8.4, A1).
pub(super) fn reply_blob(new: &NewDevice, ciphertext: Vec<u8>) -> Vec<u8> {
    reply_blob_claiming(new, TEMPORARY_SENDER_CLAIM, ciphertext)
}

/// As [`reply_blob`], with `claim` in the header instead of the all-zero one:
/// the reply of a sender that breaks the one-header rule of the temporary
/// identity.
pub(super) fn reply_blob_claiming(
    new: &NewDevice,
    claim: ClaimedPqKeyHash,
    ciphertext: Vec<u8>,
) -> Vec<u8> {
    Envelope {
        sender_identity: *new.identity.identity_public_key(),
        sender_claim: claim,
        sender_device: pigeon_crypto::device::DeviceId::new(
            pigeon_crypto::identity_records::linking_bundle::verified::LINKING_DEVICE_ID,
        )
        .expect("device 1"),
        ciphertext,
    }
    .encode()
}
