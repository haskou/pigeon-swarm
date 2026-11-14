// SPDX-License-Identifier: AGPL-3.0-only
//! The write check of `Put` on `/pigeon/mailbox/1` (ADR 0021 section 2.5): what
//! the node verifies before it stores a blob, in the order the ADR fixes,
//! cheap before expensive and nothing stored before the proof verified.
//!
//! The wire layer (`pigeon-proto`, the codec) has already done steps 2 and 3:
//! the size cap before decoding, the blob size (the cap only, until the outer
//! pad of PS-033 criterion 3 makes it exactly a bucket) and the canonical
//! decode. [`WriteService::put`] does the rest:
//!
//! - **Step 1, replica flag.** The flag on a connection without replica treatment is
//!   `INVALID`, before anything else.
//! - **Step 4, timestamp.** More than `W` ahead is refused everywhere; more than `W`
//!   behind unless the request has replica treatment. The answer carries the
//!   node's time (it reveals the clock and nothing about any mailbox).
//! - **Step 5, registration.** An unknown mailbox (or one with only a tombstone) is
//!   answered exactly like a bad proof: `DENIED`.
//! - **Step 6, digest and signature** under the *current* write key of the
//!   registration. A superseded key, another mailbox, another blob and
//!   another timestamp are all `DENIED`.
//! - **Step 7, replay.** A digest in the confirmed set is answered as applied and
//!   stores nothing, with or without replica treatment, exactly like a digest the
//!   mailbox holds (the sender's own retry): a `DENIED` there would tell a relay
//!   that replays a `Put` within the window that the reader confirmed it. Only
//!   then, without replica treatment, a timestamp below the mailbox's confirm
//!   floor is `DENIED` (the floor is for clients only). This check here only
//!   exits early; the store's own transaction repeats it and decides, so a
//!   confirm that commits between the two cannot let a confirmed blob in.
//! - **Step 8, quota** (per-mailbox blob cap and the node quota; nothing is deleted),
//!   then the store, with the 72-byte proof.
//!
//! The answer is the same for everyone who does not hold the write key
//! (steps 5 to 7), so it does not tell a prober whether a mailbox exists or
//! where its floor is. The work is the same too: an unknown mailbox is
//! checked, after the hash, against a stand-in write key whose private half
//! nobody holds, so it costs what a bad proof for a registered mailbox costs
//! (PS-554; the read path does the same since PS-527).
//!
//! **Nothing here logs a mailbox id, a blob, a proof or a key.** A failing
//! store or registry is logged with its error text only.

use std::sync::Arc;

use pigeon_crypto::{
    clock::Clock,
    error::CryptoError,
    mailbox_write_key::MailboxWritePublicKey,
    mailbox_write_proof::{BlobDigest, MailboxWriteProof},
};
use pigeon_proto::mailbox_v1::{ErrorCode, Put, Response};

use super::{
    denied,
    replay::{ConfirmHorizon, ConfirmState, ReplayWindow, node_time_ms},
};
use crate::{
    registry::MailboxRegistry,
    store::{MailboxStore, ProvenBlob, PutOutcome, PutRules, StoreError},
};

/// The write check and the store behind it.
#[derive(Clone)]
pub struct WriteService {
    registry: Arc<dyn MailboxRegistry>,
    store: Arc<dyn MailboxStore>,
    confirms: Arc<dyn ConfirmState>,
    clock: Arc<dyn Clock>,
    window: ReplayWindow,
    /// Verified against when the mailbox has no registration, so that case
    /// costs the same as a bad proof. Its private half was dropped at creation,
    /// so nothing can ever sign for it.
    stand_in_key: MailboxWritePublicKey,
}

/// The stand-in write key could not be made.
#[derive(Debug, thiserror::Error)]
#[error("cannot generate the stand-in write key: {0}")]
pub struct WriteSetupError(#[from] CryptoError);

/// What the service is made of.
pub struct WriteParts {
    /// The registrations: the current write key of a mailbox.
    pub registry: Arc<dyn MailboxRegistry>,
    /// Where an admitted blob goes.
    pub store: Arc<dyn MailboxStore>,
    /// The confirm floor and the confirmed set of each mailbox.
    pub confirms: Arc<dyn ConfirmState>,
    /// The node's clock, read once per `Put`.
    pub clock: Arc<dyn Clock>,
    /// The replay window `W`.
    pub window: ReplayWindow,
}

impl WriteService {
    /// Builds the service from its parts and makes its stand-in write key.
    ///
    /// # Errors
    /// [`WriteSetupError`] when the stand-in key cannot be made.
    pub fn new(parts: WriteParts) -> Result<Self, WriteSetupError> {
        let stand_in_key = MailboxWritePublicKey::stand_in()?;
        Ok(Self {
            registry: parts.registry,
            store: parts.store,
            confirms: parts.confirms,
            clock: parts.clock,
            window: parts.window,
            stand_in_key,
        })
    }

    /// Answers one `Put`. `connection_has_replica_treatment` is true only when
    /// the authenticated peer of the connection is one the node grants it to
    /// ([`ReplicaPeers`](super::replica::ReplicaPeers)); nothing in `put`
    /// decides it. A request has replica treatment only when the connection
    /// grants it **and** the request says it is a replica (`put.replica`): a
    /// peer's own client-style write gets the client rules.
    #[must_use]
    pub fn put(&self, connection_has_replica_treatment: bool, put: &Put) -> Response {
        if put.replica && !connection_has_replica_treatment {
            return Response::Error(ErrorCode::Invalid);
        }
        let replica = put.replica && connection_has_replica_treatment;
        let now_ms = node_time_ms(self.clock.as_ref());
        if self
            .window
            .check(now_ms, put.proof.timestamp_ms, replica)
            .is_err()
        {
            return Response::TimestampRefused {
                node_time_ms: now_ms,
            };
        }
        let registered_key = match self.registry.registration(&put.mailbox_id) {
            Ok(registration) => registration.map(|held| *held.write_public_key()),
            Err(error) => return internal(&error, "write: registry lookup failed"),
        };
        let digest = BlobDigest::of(&put.blob);
        let Ok(proof) = MailboxWriteProof::from_parts(put.proof.timestamp_ms, &put.proof.signature)
        else {
            return denied();
        };
        // An unknown mailbox is verified against the stand-in key, so it costs
        // the hash and the signature check of a bad proof (ADR 0021 section 2.5).
        let proof_is_valid = proof
            .verify(
                registered_key.as_ref().unwrap_or(&self.stand_in_key),
                &put.mailbox_id,
                &digest,
            )
            .is_ok();
        // `black_box` makes the verify result observable on every path, so a
        // release build cannot sink the stand-in verify when the key is absent.
        let proof_is_valid = std::hint::black_box(proof_is_valid);
        if registered_key.is_none() || !proof_is_valid {
            return denied();
        }
        let horizon = self.window.horizon_at(now_ms);
        match self.replay_answer(put, &digest, replica, horizon) {
            Ok(None) => {}
            Ok(Some(answer)) => return answer,
            Err(error) => return internal(&error, "write: confirm state failed"),
        }
        let write = ProvenBlob::verified(&put.blob, digest, proof);
        let rules = PutRules { replica, horizon };
        match self.store.put_under(&put.mailbox_id, &write, &rules) {
            Ok(PutOutcome::Stored | PutOutcome::Duplicate | PutOutcome::Confirmed) => Response::Put,
            Ok(PutOutcome::BelowFloor) => denied(),
            Ok(PutOutcome::QuotaExceeded) => Response::Error(ErrorCode::QuotaExceeded),
            Err(error) => internal(&error, "write: store failed"),
        }
    }

    /// Step 7 before the store (ADR 0021 sections 2.5 step 7 and 2.8): a
    /// digest in the confirmed set is answered as applied, with or without
    /// replica treatment; otherwise a client `Put` below the confirm floor is
    /// `DENIED`. `None` lets the `Put` go on to the store, which checks both
    /// again inside its transaction.
    fn replay_answer(
        &self,
        put: &Put,
        digest: &BlobDigest,
        replica: bool,
        horizon: ConfirmHorizon,
    ) -> Result<Option<Response>, StoreError> {
        if self
            .confirms
            .is_confirmed(&put.mailbox_id, digest, horizon)?
        {
            return Ok(Some(Response::Put));
        }
        if !replica && put.proof.timestamp_ms < self.confirms.floor_ms(&put.mailbox_id)? {
            return Ok(Some(denied()));
        }
        Ok(None)
    }
}

fn internal(error: &StoreError, what: &str) -> Response {
    tracing::error!(%error, "{what}");
    Response::Error(ErrorCode::Internal)
}
