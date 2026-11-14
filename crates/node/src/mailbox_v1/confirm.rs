// SPDX-License-Identifier: AGPL-3.0-only
//! `ConfirmMailbox` on `/pigeon/mailbox/1` (ADR 0021 sections 2.8 and 2.11):
//! the reader of a mailbox confirms the blobs it processed, proven by its
//! mailbox key `MK`, and the node deletes them, raises the confirm floor and
//! remembers the digests.
//!
//! The wire layer has already capped the request at 2 960 bytes and decoded it
//! into exact lengths and 1 to 64 strictly ascending digests. Then, in order
//! (holder SL-HOLD-PS162, H1):
//!
//! 1. **The registration** of the mailbox id, read and not branched on before
//!    the verify.
//! 2. **The window.** A `confirm_ts` more than `W` ahead of the node's clock is
//!    answered `TIMESTAMP_REFUSED` with the node's time, for a held and an
//!    unknown mailbox alike: the answer reveals the clock and nothing else
//!    (ADR 0021 section 2.12). There is no lower bound, so a replica's late
//!    confirm still applies.
//! 3. **One signature check**, against the `MK` of the registration, or against
//!    a stand-in mailbox key whose private half nobody holds when there is no
//!    registration (an unknown or tombstoned id). The signed bytes are rebuilt
//!    by `pigeon-crypto` from the key the node holds (the mailbox id is derived
//!    from it), the time and the digests, never read from the request. An
//!    unknown id, a tombstone, a bad signature and a signature by another key
//!    therefore cost the same work and get the same `DENIED` (ADR 0021 section
//!    2.5, equal work).
//! 4. **The apply**, only after the verify: the [`ConfirmState`] deletes,
//!    raises the floor and fills the set as one step; a replay changes nothing
//!    and writes nothing. Nothing is written or deleted on any refusal.
//!
//! The answer of an applied confirm is the empty `ConfirmMailbox`, whether or
//! not a named blob was held (section 2.12). Nothing here logs a mailbox id, a
//! digest or a signature.

use std::sync::Arc;

use pigeon_crypto::{
    clock::Clock, error::CryptoError, mailbox_confirm_proof::MailboxConfirmProof,
    mailbox_key::MailboxPublicKey,
};
use pigeon_proto::mailbox_v1::{ConfirmMailbox, ErrorCode, Response};

use super::{
    denied,
    replay::{ConfirmState, ReplayWindow, VerifiedConfirm, node_time_ms},
};
use crate::{registry::MailboxRegistry, store::StoreError};

/// The confirm check and the state it applies to.
pub struct ConfirmService {
    registry: Arc<dyn MailboxRegistry>,
    confirms: Arc<dyn ConfirmState>,
    clock: Arc<dyn Clock>,
    window: ReplayWindow,
    /// Verified against when the mailbox has no registration, so that case
    /// costs the signature check of a bad proof. Its private half was dropped
    /// at creation, so nothing can ever sign for it.
    stand_in_key: MailboxPublicKey,
}

/// What a [`ConfirmService`] is made of.
pub struct ConfirmParts {
    /// The registrations: the mailbox key `MK` of each mailbox.
    pub registry: Arc<dyn MailboxRegistry>,
    /// The floor, the confirmed set and the blobs a confirm deletes.
    pub confirms: Arc<dyn ConfirmState>,
    /// The node's clock, read once per confirm.
    pub clock: Arc<dyn Clock>,
    /// The replay window `W`, the one the `Put`s have.
    pub window: ReplayWindow,
}

/// The stand-in mailbox key could not be made.
#[derive(Debug, thiserror::Error)]
#[error("cannot generate the stand-in mailbox key: {0}")]
pub struct ConfirmSetupError(#[from] CryptoError);

impl ConfirmService {
    /// Builds the service from its parts and makes its stand-in mailbox key.
    ///
    /// # Errors
    /// [`ConfirmSetupError`] when the stand-in key cannot be made.
    pub fn new(parts: ConfirmParts) -> Result<Self, ConfirmSetupError> {
        Ok(Self {
            registry: parts.registry,
            confirms: parts.confirms,
            clock: parts.clock,
            window: parts.window,
            stand_in_key: MailboxPublicKey::stand_in()?,
        })
    }

    /// Answers one `ConfirmMailbox` (steps in the module documentation). Any
    /// connection may send one: the confirm is self-certifying and not bound
    /// to a node (ADR 0021 section 2.11).
    #[must_use]
    pub fn confirm(&self, request: &ConfirmMailbox) -> Response {
        let registered_key = match self.registry.registration(&request.mailbox_id) {
            Ok(registration) => registration.map(|held| *held.mailbox_public_key()),
            Err(error) => return internal(&error, "confirm: registry lookup failed"),
        };
        let now_ms = node_time_ms(self.clock.as_ref());
        if self.window.is_too_far_ahead(now_ms, request.confirm_ts_ms) {
            return Response::TimestampRefused {
                node_time_ms: now_ms,
            };
        }
        let Ok(proof) = MailboxConfirmProof::from_bytes(&request.signature) else {
            return denied();
        };
        // An unknown or tombstoned id is verified against the stand-in key, so
        // it costs the signature check of a bad proof (ADR 0021 section 2.5).
        let proof_is_valid = proof
            .verify(
                registered_key.as_ref().unwrap_or(&self.stand_in_key),
                request.confirm_ts_ms,
                &request.digests,
            )
            .is_ok();
        // `black_box` makes the verify result observable on every path, so a
        // release build cannot sink the stand-in verify when the key is absent.
        let proof_is_valid = std::hint::black_box(proof_is_valid);
        let Some(mailbox_key) = registered_key.filter(|_| proof_is_valid) else {
            return denied();
        };
        // The mailbox the signature is for: derived from the key it verified
        // under, never taken from the request.
        let mailbox_id = mailbox_key.mailbox_id();
        let confirm = VerifiedConfirm::new(
            &mailbox_id,
            request.confirm_ts_ms,
            &request.digests,
            self.window,
            now_ms,
        );
        match self.confirms.apply(&confirm) {
            Ok(()) => Response::ConfirmMailbox,
            Err(error) => internal(&error, "confirm: the confirm state failed"),
        }
    }
}

fn internal(error: &StoreError, what: &str) -> Response {
    tracing::error!(%error, "{what}");
    Response::Error(ErrorCode::Internal)
}
