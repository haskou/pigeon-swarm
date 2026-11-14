// SPDX-License-Identifier: AGPL-3.0-only
//! The intro queues of the node: the handlers of `ReserveIntro`, `PutIntro`,
//! `ReadIntro`, `ConfirmIntro` and `ConfirmLinkingIntro`, the expiry and the
//! purge (ADR 0021 section 2.7, ADR 0025 section 2.8.3).
//!
//! **Answers.** Every refusal of `ReserveIntro` (limiter, not the custodian,
//! unknown or revoked device) is [`ReserveOutcome::Denied`], the same shape.
//! `QUOTA_EXCEEDED` ([`PutOutcome::QuotaExceeded`]) is for a `PutIntro` that
//! passed its ticket and does not fit. Every other refusal of `PutIntro` and
//! `ReadIntro` is `Denied`.
//!
//! **The order of `ReserveIntro`.** The custodian lookup, then the limiter, then
//! the ticket, then the charge. Both decisions are read before either refuses,
//! so every refusal pays the lookup (ADR 0021 section 2.14).
//!
//! **A ticket only after the limiter.** [`IntroService::reserve`] is the only
//! caller of the book's `issue_intro_ticket`, and it calls it only after
//! [`IntroLimiter::allows`](super::limiter::IntroLimiter::allows) said yes.
//!
//! **No signature check under the state lock.** `ReadIntro`, `ConfirmIntro`
//! and `ConfirmLinkingIntro` take the owner key under the lock, verify the proof
//! with the lock released, and re-check the owner after locking again
//! (SL-PS584 F1), so a slow verify cannot stall the other handlers.
//!
//! This module holds the shared state and the helpers every handler needs
//! (construction, time, who owns a queue, giving a released share back); the
//! handlers themselves are split by what they do: `reserve` issues the
//! ticket, `data_path` stores and serves the blobs (`PutIntro`, `ReadIntro`),
//! `intro_confirm` deletes named blobs of a device's own queue
//! (`ConfirmIntro`), `linking_confirm` deletes named blobs of a temporary queue
//! (`ConfirmLinkingIntro`), `housekeeping` deletes what
//! expired, what a key change or a bundle close orphaned, and what a linking
//! queue opens or closes.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex, Weak},
    time::{SystemTime, UNIX_EPOCH},
};

use libp2p::PeerId;
use pigeon_crypto::{clock::Clock, device_auth::DeviceAuthPublicKey, error::CryptoError};
use pigeon_proto::mailbox_v1::{
    IntroBlobName, IntroQueueKey, IntroTicket, limits::ACCOUNT_ID_BYTES,
};

use super::{
    ledger::{Ledger, QueueKind},
    limiter::IntroLimiter,
    limits::IntroLimits,
    ports::{
        IntroConfirmVerifier, IntroDevices, IntroQueueKeys, IntroReadVerifier,
        LinkingConfirmVerifier, PeriodicExpiry,
    },
    store::{IntroBlobId, IntroStore, IntroStoreError, Removed},
};
use crate::{challenge::ChallengeBook, connection_gate::SourcePrefix, store::lock};

mod data_path;
mod housekeeping;
mod intro_confirm;
mod linking_confirm;
mod reserve;

/// Who is asking: the source prefix of the connection (the limiter's and the
/// share's requester) and the peer id the transport authenticated (what a
/// ticket is bound to). Never read from the message.
///
/// No `Debug`: the source prefix must never be logged (ADR 0014 section 2.7;
/// logs reach disk). A caller that needs to describe a [`Requester`] for a
/// trace does so field by field, never with `{:?}` on the whole value.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Requester {
    /// The network prefix of the remote address.
    pub prefix: SourcePrefix,
    /// The authenticated peer id.
    pub peer: PeerId,
}

/// The answer to `ReserveIntro`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use = "every outcome is an answer to the requester"]
pub enum ReserveOutcome {
    /// A single-use ticket, valid for the challenge time to live.
    Ticket(IntroTicket),
    /// `DENIED`: no ticket, whatever the reason.
    Denied,
}

/// The answer to `PutIntro`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use = "every outcome is an answer to the requester"]
pub enum PutOutcome {
    /// The blob is stored and the ticket spent.
    Stored,
    /// `DENIED`: a bad size, an unknown, foreign or expired ticket, or a node
    /// that is no longer the custodian.
    Denied,
    /// `QUOTA_EXCEEDED`: the ticket was spent and the blob does not fit. Nothing
    /// was deleted to make room.
    QuotaExceeded,
}

/// One blob of a `ReadIntro` answer, with the name a confirm gives it back by
/// on the wire (ADR 0025 section 2.8.3).
#[derive(Clone, PartialEq, Eq)]
pub struct IntroBlob {
    /// The row of the store, which the deletes of this service use. Never
    /// sent: the row ids are one counter over every queue, so they would tell a
    /// reader how many blobs others wrote.
    pub id: IntroBlobId,
    /// The `SHA-256` of `bytes`, the name the wire carries.
    pub name: IntroBlobName,
    /// The ciphertext, as it was written.
    pub bytes: Vec<u8>,
}

impl std::fmt::Debug for IntroBlob {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IntroBlob")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("len", &self.bytes.len())
            .finish()
    }
}

/// The answer to `ReadIntro`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[must_use = "every outcome is an answer to the requester"]
pub enum ReadOutcome {
    /// The unexpired blobs, oldest first, each with its name. Nothing was
    /// deleted: only a confirm deletes a blob.
    Blobs(Vec<IntroBlob>),
    /// `DENIED`: a bad challenge, an unknown or revoked device, or a bad proof.
    Denied,
}

/// The answer to `ConfirmIntro` (ADR 0021 section 2.7) and to
/// `ConfirmLinkingIntro` (ADR 0025 section 2.8.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use = "every outcome is an answer to the requester"]
pub enum ConfirmOutcome {
    /// The named blobs that were still in the queue are deleted and their
    /// writers' shares released. The answer does not say how many there were.
    Confirmed,
    /// `DENIED`: a foreign, spent or expired nonce, a queue without the owner
    /// the confirm needs (for `ConfirmIntro` the custodian key of the device,
    /// for `ConfirmLinkingIntro` a linking binding), or a proof that does not
    /// verify. Nothing was deleted.
    Denied,
}

/// The linking reserve has no 256 KiB free for one more invitation (ADR 0025
/// R8): the invitation is refused, as `QUOTA_EXCEEDED`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("the linking reserve has no 256 KiB free")]
pub struct LinkingReserveFull;

/// The intro service could not be built.
#[derive(Debug, thiserror::Error)]
pub enum IntroSetupError {
    /// The stored blobs could not be read or the linking rows deleted.
    #[error(transparent)]
    Store(#[from] IntroStoreError),
    /// The stand-in read key could not be made (no randomness). Carries no key.
    #[error("cannot generate the stand-in intro read key: {0}")]
    StandInKey(#[from] CryptoError),
}

struct State {
    store: IntroStore,
    ledger: Ledger,
    limiter: IntroLimiter,
    /// Temporary linking queues and the device key each is bound to.
    linking: HashMap<IntroQueueKey, DeviceAuthPublicKey>,
}

/// The intro queues of one node. See the module documentation.
pub struct IntroService {
    limits: IntroLimits,
    clock: Arc<dyn Clock>,
    challenges: Arc<ChallengeBook>,
    devices: Arc<dyn IntroDevices>,
    queue_keys: Arc<dyn IntroQueueKeys>,
    verifier: Arc<dyn IntroReadVerifier>,
    confirm_verifier: Arc<dyn LinkingConfirmVerifier>,
    intro_confirm_verifier: Arc<dyn IntroConfirmVerifier>,
    /// Verified against when a `ReadIntro` names a queue this node has no
    /// owner key for (no linking binding and no custodian key), a
    /// `ConfirmIntro` names a queue with no custodian key, or a
    /// `ConfirmLinkingIntro` names a queue with no linking binding, so that
    /// case costs the same signature check as a bound queue with a bad proof
    /// (ADR 0021 sections 2.4 and 2.7, no disclosure of custodianship;
    /// SL-PS584 F3). Its private half was dropped at creation, so nothing can
    /// ever sign for it.
    stand_in_key: DeviceAuthPublicKey,
    /// What the periodic sweep also expires (the linking registry). Weak, and
    /// never locked together with `state`.
    periodic: Mutex<Vec<Weak<dyn PeriodicExpiry>>>,
    state: Mutex<State>,
}

/// The collaborators of an [`IntroService`].
pub struct IntroPorts {
    /// The node's read-challenge book; the tickets live in it.
    pub challenges: Arc<ChallengeBook>,
    /// The custodian lookup.
    pub devices: Arc<dyn IntroDevices>,
    /// The queue key derivation.
    pub queue_keys: Arc<dyn IntroQueueKeys>,
    /// The intro read proof check.
    pub verifier: Arc<dyn IntroReadVerifier>,
    /// The linking confirm proof check (ADR 0025 section 2.8.3).
    pub confirm_verifier: Arc<dyn LinkingConfirmVerifier>,
    /// The intro confirm proof check (ADR 0021 section 2.7).
    pub intro_confirm_verifier: Arc<dyn IntroConfirmVerifier>,
    /// The time source.
    pub clock: Arc<dyn Clock>,
}

impl IntroService {
    /// A service over `store`, with the ledger restored from the blobs already
    /// stored. The source prefixes are not stored, so the restored bytes count
    /// as one unknown-source share that scales down every prefix's allowance
    /// until they are confirmed, expire or are purged (ADR 0021 section 2.7,
    /// Q11; spec section 4).
    ///
    /// Every linking row is deleted first: a linking queue is bound to a
    /// temporary device key kept only in the service state's `linking` map
    /// (memory, not the store), and that binding does not survive a restart. Restoring such a
    /// row into the ledger without its binding would orphan it: `queue_owner`
    /// would fall through to the join's custodian key, which is `None` for the
    /// temporary account, so nobody could read, confirm or close it, and it
    /// would hold the linking reserve for the full 30-day expiry at no further
    /// cost to its writers (ADR 0021 section 2.7 "deleted with" the bundle;
    /// security-lead review, finding 1).
    ///
    /// # Errors
    /// [`IntroSetupError`] when the stored blobs cannot be read or deleted, or
    /// the stand-in read key cannot be made.
    pub fn new(
        limits: IntroLimits,
        store: IntroStore,
        ports: IntroPorts,
    ) -> Result<Self, IntroSetupError> {
        let stand_in_key = DeviceAuthPublicKey::stand_in()?;
        store.delete_all_linking()?;
        let mut ledger = Ledger::new(limits);
        for blob in store.usage()? {
            ledger.restore(blob.id, &blob.queue, blob.kind, blob.size);
        }
        Ok(Self {
            limits,
            clock: ports.clock,
            challenges: ports.challenges,
            devices: ports.devices,
            queue_keys: ports.queue_keys,
            verifier: ports.verifier,
            confirm_verifier: ports.confirm_verifier,
            intro_confirm_verifier: ports.intro_confirm_verifier,
            stand_in_key,
            periodic: Mutex::new(Vec::new()),
            state: Mutex::new(State {
                store,
                ledger,
                limiter: IntroLimiter::new(&limits.rates()),
                linking: HashMap::new(),
            }),
        })
    }

    fn now(&self) -> SystemTime {
        self.clock.now()
    }

    /// Seconds since the Unix epoch, saturating at zero for a clock before it.
    fn unix_seconds(now: SystemTime) -> i64 {
        now.duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|elapsed| i64::try_from(elapsed.as_secs()).ok())
            .unwrap_or(0)
    }

    fn oldest_unexpired(&self, now: SystemTime) -> i64 {
        let expiry = i64::try_from(self.limits.expiry().as_secs()).unwrap_or(i64::MAX);
        Self::unix_seconds(now).saturating_sub(expiry)
    }

    /// The device key allowed to read `queue`: the key a temporary linking
    /// queue is bound to, or the custodian key of the node's join. Both paths
    /// make one custodian lookup, so they cost the same.
    fn queue_owner(
        &self,
        state: &State,
        queue: &IntroQueueKey,
        account_id: &[u8; ACCOUNT_ID_BYTES],
        device_id: u8,
    ) -> Option<DeviceAuthPublicKey> {
        if let Some(key) = state.linking.get(queue) {
            // The custodian lookup is made and its answer dropped, so a
            // linking queue costs the lookup of an account this node has no
            // join for, and the response time does not tell a linking queue
            // from an unknown account or a custodian queue (SL-PS584 F2, ADR
            // 0021 section 2.14). A failure here changes nothing: the queue
            // is bound, and the binding decides.
            std::hint::black_box(self.devices.custodian_key(account_id, device_id).ok());
            return Some(*key);
        }
        self.devices
            .custodian_key(account_id, device_id)
            .unwrap_or_else(|_| {
                tracing::warn!("the intro custodian lookup failed; answering DENIED");
                None
            })
    }

    /// Deletes the blobs that have waited for the expiry (30 days by default),
    /// under a state the caller already locked. Shared by the opportunistic
    /// expiry of `PutIntro` and `ReadIntro` and by the periodic [`Self::expire`].
    fn expire_locked(&self, state: &mut State, now: SystemTime) -> Result<usize, IntroStoreError> {
        let removed = state.store.delete_older_than(self.oldest_unexpired(now))?;
        Ok(Self::release(state, &removed))
    }

    /// Gives the writers' shares of `removed` back to the ledger. Shared by
    /// the confirm, the expiry and every purge.
    fn release(state: &mut State, removed: &[Removed]) -> usize {
        for blob in removed {
            state
                .ledger
                .release(blob.id, &blob.queue, blob.kind, blob.size);
        }
        removed.len()
    }

    /// Bytes `prefix` holds unconfirmed, for the tests and the status.
    #[must_use]
    pub fn prefix_bytes(&self, prefix: SourcePrefix) -> u64 {
        lock(&self.state).ledger.prefix_bytes(prefix)
    }

    /// Bytes of the linking reserve given out: the stored linking blobs plus
    /// the earmarks of the live invitations, for the tests and the status.
    #[must_use]
    pub fn linking_committed_bytes(&self) -> u64 {
        lock(&self.state).ledger.linking_committed_bytes()
    }

    /// Bytes held in a slice of the budget, for the tests and the status.
    #[must_use]
    pub fn slice_bytes(&self, kind: QueueKind) -> u64 {
        lock(&self.state).ledger.slice_bytes(kind)
    }
}
