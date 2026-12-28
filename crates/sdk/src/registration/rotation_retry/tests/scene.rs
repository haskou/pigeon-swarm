// SPDX-License-Identifier: AGPL-3.0-only
//! The people of the retry tests: the vault of a device draft with real keys, a
//! manual clock, a class U node that answers `Register` from a script, and a
//! vault that refuses the permit of a removed device after a number of sends.

use crate::identifiers::NetworkId as SdkNetworkId;
use std::{
    collections::VecDeque,
    future::Future,
    sync::atomic::{AtomicUsize, Ordering},
    time::Duration,
};

use pigeon_crypto::clock::timeout;
use pigeon_crypto::{
    clock::Clock, mailbox_key::MailboxKey, mailbox_registration::MailboxRegistration,
    mailbox_write_key::MailboxWritePublicKey, mothers,
};
use pigeon_platform::clock::ManualClock;
use pigeon_platform::timer::TokioTimer;
use pigeon_proto::{
    identity_records::NetworkId,
    mailbox_id::MailboxId,
    mailbox_v1::{ErrorCode, MailboxBlobDigests},
};
use pigeon_store::{
    error::{MailboxError, StoreError},
    own_mailboxes::{AcceptedVersion, OwnMailbox},
};

use crate::{
    error::{SdkError, TransportError},
    linking::{DeviceDraft, DeviceDrafter, ProvisionedSeed},
    mailbox_vault::{
        MailboxVault, ProvenNode, RegisteredAt as _, RegisteringVault, SendPermit, SharedVault,
    },
    new_device_draft::{MemoryDrafter, ProfileEnvironment},
    port::OwnMailboxNode,
    registration::{
        PendingRotation, RegisterKind, RotationRegisterOutcome, RotationRegisterRetry,
        RotationRetryCause,
    },
    test_network,
};

const PASSWORD: &str = "a password for the retry tests";

/// The class U node the rotations register at, and another one.
pub(super) const OWN_NODE: &str = crate::test_profile_net::ADDRESS_ONE;
pub(super) const OTHER_NODE: &str = crate::test_profile_net::ADDRESS_TWO;

/// The time every scene starts at, in Unix seconds: a day in 2027.
const NOW_SECONDS: u64 = 1_800_000_000;

/// No call of these tests takes longer: a retry that sleeps its 60 seconds
/// fails here instead of hanging the run.
const WAIT_LIMIT: Duration = Duration::from_secs(5);

/// The smallest step of the clocks of these tests.
pub(super) const ONE_MILLISECOND: Duration = Duration::from_millis(1);

/// `QUOTA_EXCEEDED`, as a class U node answers it.
pub(super) fn quota_exceeded() -> TransportError {
    TransportError::Rejected(ErrorCode::QuotaExceeded)
}

/// No answer: the request timed out.
pub(super) fn timed_out() -> TransportError {
    TransportError::TimedOut
}

/// No answer: the node ended the stream.
pub(super) fn stream_ended() -> TransportError {
    TransportError::request(std::io::Error::other("the stream ended"))
}

/// What one call of the retry did, as the tests compare it.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Ended {
    /// A node accepted this version of the mailbox.
    Registered(u64),
    /// The call sent a `Register` that failed in a way that is retried.
    Retrying,
    /// The wait is not over: nothing was sent.
    Waiting,
    /// The call failed and is not retried.
    Failed(SdkError),
    /// The call did not end within [`WAIT_LIMIT`].
    TookTooLong,
}

/// One `Register` the node double received.
pub(super) struct Received {
    pub(super) version: u64,
    /// The 138 bytes of record content, signature included.
    pub(super) content: Vec<u8>,
    pub(super) mailbox_id: MailboxId,
    pub(super) write_public_key: MailboxWritePublicKey,
    /// Whether the signature under the mailbox key verifies, as a node checks.
    pub(super) signature_valid: bool,
}

/// A class U node that answers `Register` from a script, one answer each, and
/// accepts once the script is empty (or refuses forever, see
/// [`RotationNode::refusing_always`]). It records every record it received.
pub(super) struct RotationNode {
    scripted: VecDeque<Result<(), TransportError>>,
    forever: Option<TransportError>,
    received: Vec<Received>,
}

impl RotationNode {
    /// A node that answers the first `Register`s with `answers`, then accepts.
    pub(super) fn answering(answers: Vec<Result<(), TransportError>>) -> Self {
        Self {
            scripted: answers.into(),
            forever: None,
            received: Vec::new(),
        }
    }

    /// A node that refuses every `Register` with `error` until
    /// [`RotationNode::accepting_from_now`].
    pub(super) fn refusing_always(error: TransportError) -> Self {
        Self {
            scripted: VecDeque::new(),
            forever: Some(error),
            received: Vec::new(),
        }
    }

    /// From the next `Register` on, the node accepts.
    pub(super) fn accepting_from_now(&mut self) {
        self.forever = None;
        self.scripted.clear();
    }

    /// Every `Register` received, oldest first.
    pub(super) fn received(&self) -> &[Received] {
        &self.received
    }

    /// How many `Register`s were received.
    pub(super) fn sent(&self) -> usize {
        self.received.len()
    }

    /// The versions of the records received, oldest first.
    pub(super) fn versions(&self) -> Vec<u64> {
        self.received.iter().map(|record| record.version).collect()
    }
}

impl OwnMailboxNode for RotationNode {
    fn register(
        &mut self,
        record: &MailboxRegistration,
        _permit: SendPermit<'_>,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        self.received.push(Received {
            version: record.version(),
            content: record.content_bytes().to_vec(),
            mailbox_id: record.mailbox_id(),
            write_public_key: *record.write_public_key(),
            signature_valid: record.verify_signature().is_ok(),
        });
        let answer = match &self.forever {
            Some(error) => Err(error.clone()),
            None => self.scripted.pop_front().unwrap_or(Ok(())),
        };
        std::future::ready(answer)
    }

    fn node_peer_id(&self) -> Option<Vec<u8>> {
        crate::scripted::peer_id_at(OWN_NODE)
    }

    fn fetch(
        &mut self,
        _mailbox_key: &MailboxKey,
    ) -> impl Future<Output = Result<Vec<Vec<u8>>, TransportError>> + Send {
        std::future::ready(Err(TransportError::UnexpectedResponse))
    }

    fn confirm(
        &mut self,
        _mailbox_key: &MailboxKey,
        _confirm_ts_ms: u64,
        _digests: &MailboxBlobDigests,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        std::future::ready(Err(TransportError::UnexpectedResponse))
    }
}

/// A vault that is a removed device after `allowed` sends: it refuses the
/// permit of every later send, as a profile does for a device its account
/// removed meanwhile (ADR 0027 section 2.4). The rest is the draft vault.
pub(super) struct RemovedAfterSends {
    inner: SharedVault,
    allowed: usize,
    asked: AtomicUsize,
}

impl RemovedAfterSends {
    pub(super) fn new(inner: SharedVault, allowed: usize) -> Self {
        Self {
            inner,
            allowed,
            asked: AtomicUsize::new(0),
        }
    }
}

impl MailboxVault for RemovedAfterSends {
    fn refuse_when_removed(&self) -> Result<SendPermit<'_>, SdkError> {
        if self.asked.fetch_add(1, Ordering::SeqCst) >= self.allowed {
            return Err(SdkError::OwnDeviceRemoved);
        }
        self.inner.refuse_when_removed()
    }

    fn load(&self, network: &SdkNetworkId) -> Result<Option<OwnMailbox>, StoreError> {
        self.inner.load(network)
    }

    fn create(&self, network: &SdkNetworkId, clock: &dyn Clock) -> Result<OwnMailbox, StoreError> {
        self.inner.create(network, clock)
    }

    fn rotate(&self, mailbox: &OwnMailbox, clock: &dyn Clock) -> Result<OwnMailbox, StoreError> {
        self.inner.rotate(mailbox, clock)
    }

    fn registered_version(
        &self,
        mailbox: &OwnMailbox,
        node_peer_id: &[u8],
    ) -> Result<Option<AcceptedVersion>, StoreError> {
        self.inner.registered_version(mailbox, node_peer_id)
    }
}

impl RegisteringVault for RemovedAfterSends {
    fn mark_registered(&self, mailbox: &OwnMailbox, node: &ProvenNode) -> Result<(), StoreError> {
        self.inner.mark_registered(mailbox, node)
    }

    fn move_registered(&self, mailbox: &OwnMailbox, node: &ProvenNode) -> Result<(), StoreError> {
        self.inner.move_registered(mailbox, node)
    }
}

/// A vault whose store cannot write that a node accepted a version, or whose
/// mailbox another handle moved on before a rotation. The rest is the draft
/// vault.
pub(super) struct ForgetfulVault {
    inner: SharedVault,
    changed_meanwhile: bool,
}

impl ForgetfulVault {
    pub(super) const fn new(inner: SharedVault) -> Self {
        Self {
            inner,
            changed_meanwhile: false,
        }
    }

    pub(super) const fn changed_meanwhile(inner: SharedVault) -> Self {
        Self {
            inner,
            changed_meanwhile: true,
        }
    }
}

impl MailboxVault for ForgetfulVault {
    fn refuse_when_removed(&self) -> Result<SendPermit<'_>, SdkError> {
        self.inner.refuse_when_removed()
    }

    fn load(&self, network: &SdkNetworkId) -> Result<Option<OwnMailbox>, StoreError> {
        self.inner.load(network)
    }

    fn create(&self, network: &SdkNetworkId, clock: &dyn Clock) -> Result<OwnMailbox, StoreError> {
        self.inner.create(network, clock)
    }

    fn rotate(&self, mailbox: &OwnMailbox, clock: &dyn Clock) -> Result<OwnMailbox, StoreError> {
        if self.changed_meanwhile {
            return Err(StoreError::Mailbox(MailboxError::OwnMailboxChanged));
        }
        self.inner.rotate(mailbox, clock)
    }

    fn registered_version(
        &self,
        mailbox: &OwnMailbox,
        node_peer_id: &[u8],
    ) -> Result<Option<AcceptedVersion>, StoreError> {
        self.inner.registered_version(mailbox, node_peer_id)
    }
}

impl RegisteringVault for ForgetfulVault {
    fn mark_registered(&self, _: &OwnMailbox, _: &ProvenNode) -> Result<(), StoreError> {
        Err(StoreError::BackendFault(None))
    }

    fn move_registered(&self, _: &OwnMailbox, _: &ProvenNode) -> Result<(), StoreError> {
        Err(StoreError::BackendFault(None))
    }
}

/// A device with real mailbox keys, a manual clock and one retry.
pub(super) struct Scene {
    pub(super) clock: ManualClock,
    keys: Box<dyn DeviceDraft>,
    pub(super) retry: RotationRegisterRetry,
}

impl Scene {
    pub(super) fn new() -> Self {
        let seed = mothers::seed_a().expect("a well-formed seed");
        let keys = MemoryDrafter::new(PASSWORD, ProfileEnvironment::for_open())
            .expect("a password that can be set")
            .draft(&ProvisionedSeed::new(&seed))
            .expect("a draft");
        Self {
            clock: ManualClock::at_unix_secs(NOW_SECONDS),
            keys,
            retry: RotationRegisterRetry::new(),
        }
    }

    /// The vault of the device: it holds the newest local version of every
    /// mailbox.
    pub(super) fn vault(&self) -> &SharedVault {
        self.keys.mailboxes().vault()
    }

    pub(super) fn network(name: &str) -> NetworkId {
        test_network::network(name.as_bytes())
    }

    /// A mailbox whose version 1 the node at [`OWN_NODE`] accepted and that a
    /// rotation moved to version 2: the `Register` a rotation sends is a
    /// replace at a node that holds the mailbox.
    pub(super) fn replacing(&self, name: &str) -> NetworkId {
        let network = Self::network(name);
        let created = self
            .vault()
            .create(&SdkNetworkId::from_proto(network.clone()), &self.clock)
            .expect("a mailbox is made");
        self.vault()
            .mark_at(&created, OWN_NODE)
            .expect("version 1 is recorded as accepted");
        self.vault()
            .rotate(&created, &self.clock)
            .expect("the rotation makes version 2");
        network
    }

    /// A mailbox at version 1 that no node accepted: its `Register` is an
    /// insert.
    pub(super) fn inserting(&self, name: &str) -> NetworkId {
        let network = Self::network(name);
        self.vault()
            .create(&SdkNetworkId::from_proto(network.clone()), &self.clock)
            .expect("a mailbox is made");
        network
    }

    /// Another rotation, made while an earlier `Register` still waits: returns
    /// the new local version.
    pub(super) fn rotate_again(&self, network: &NetworkId) -> u64 {
        let current = self.stored(network);
        self.vault()
            .rotate(&current, &self.clock)
            .expect("the rotation makes the next version")
            .registration_version()
    }

    /// The mailbox as the vault holds it now.
    pub(super) fn stored(&self, network: &NetworkId) -> OwnMailbox {
        self.vault()
            .load(&SdkNetworkId::from_proto(network.clone()))
            .expect("the vault reads")
            .expect("the mailbox exists")
    }

    /// The newest local version of the mailbox.
    pub(super) fn version(&self, network: &NetworkId) -> u64 {
        self.stored(network).registration_version()
    }

    /// The public half of the current write key of the mailbox.
    pub(super) fn write_public(&self, network: &NetworkId) -> MailboxWritePublicKey {
        self.stored(network)
            .write_key()
            .public_key()
            .expect("a public half")
    }

    /// The version of the mailbox that the device recorded the node as having
    /// accepted.
    pub(super) fn recorded_at(&self, network: &NetworkId, node_address: &str) -> Option<u64> {
        self.vault()
            .version_at(&self.stored(network), node_address)
            .expect("the vault reads")
    }

    /// Moves the clock of the device forward.
    pub(super) fn advance(&self, by: Duration) {
        self.clock.advance(by);
    }

    /// One call of the retry for a rotation: a replace at [`OWN_NODE`].
    pub(super) async fn register(&self, node: &mut RotationNode, network: &NetworkId) -> Ended {
        self.register_as(node, network, RegisterKind::Replace).await
    }

    /// One call of the retry for a `Register` of `kind`.
    pub(super) async fn register_as(
        &self,
        node: &mut RotationNode,
        network: &NetworkId,
        kind: RegisterKind,
    ) -> Ended {
        self.register_on(self.vault(), node, network, kind).await
    }

    /// One call of the retry over `vault`, bounded by [`WAIT_LIMIT`].
    pub(super) async fn register_on<V: RegisteringVault + ?Sized>(
        &self,
        vault: &V,
        node: &mut RotationNode,
        network: &NetworkId,
        kind: RegisterKind,
    ) -> Ended {
        let call = self
            .retry
            .register(node, OWN_NODE, vault, &self.clock, network, kind);
        match timeout(&TokioTimer, WAIT_LIMIT, call).await {
            Ok(Ok(RotationRegisterOutcome::Registered(mailbox))) => {
                Ended::Registered(mailbox.registration_version())
            }
            Ok(Ok(RotationRegisterOutcome::Retrying)) => Ended::Retrying,
            Ok(Ok(RotationRegisterOutcome::Waiting)) => Ended::Waiting,
            Ok(Err(error)) => Ended::Failed(error),
            Err(_) => Ended::TookTooLong,
        }
    }

    /// The status a UI would show: network, cause and failed attempts of every
    /// pending rotation, in the order the retry reports them.
    pub(super) fn pending(&self) -> Vec<(NetworkId, RotationRetryCause, u32)> {
        self.retry
            .status()
            .iter()
            .map(|rotation: &PendingRotation| {
                (
                    rotation.network().as_proto().clone(),
                    rotation.cause(),
                    rotation.failed_attempts(),
                )
            })
            .collect()
    }
}
