// SPDX-License-Identifier: AGPL-3.0-only
//! What the node answers on `/pigeon/mailbox/1` (ADR 0021 section 2.12),
//! independent of the network: a [`Request`] in, a [`Response`] out.
//!
//! This service answers three requests:
//!
//! - **`Register`** hands the decoded record to the
//!   [`RegistrationService`], which
//!   applies the record rules and the owner's admission policy (section 2.3).
//! - **`Challenge`** with the purpose "mailbox read" issues a one-time nonce
//!   for any mailbox id (section 2.4), so issuing tells nothing about which
//!   mailboxes exist.
//! - **`Get`** is checked by the [`MailboxAuth`] port (`MailboxReadAuth`
//!   in the node) *before* the store is touched, so an unknown mailbox, a
//!   mailbox with only a tombstone and a bad proof get the same answer.
//!
//! Every other request of the protocol is answered `DENIED` and touches
//! nothing, until the work that owns it lands: `Put` (the write-proof check,
//! PS-497) and the intro requests with the intro read challenge (PS-515). The
//! answer is the one shape of refusal of section 2.7, so a client cannot tell
//! "not served yet" from "not allowed".
//!
//! **One answer shape for refusals.** Every reason a record or a read is
//! refused is `DENIED`: a version at or below the floor, a tombstone, the held
//! version with other bytes and a signature that does not verify (a record),
//! and an unknown mailbox, a bad proof and a foreign or spent challenge (a
//! read). The floor is checked before the signature (section 2.3), so a
//! distinct code for "version not above the floor" would tell a prober that is
//! not the owner which mailbox keys the node holds or held. A client that must
//! rotate learns it from its own record, which it holds: after a refusal of
//! its current record it submits the next version (see `docs/guide/node.md`).

use std::sync::Arc;

use libp2p::PeerId;
use pigeon_proto::mailbox_v1::{
    ChallengeRequest, ErrorCode, Get, Request, Response,
    limits::{MAX_GET_BLOBS, MAX_GET_RESPONSE_BLOB_BYTES},
};

use crate::{
    auth::{AuthDecision, GetAuthRequest, MailboxAuth},
    registration::RegistrationService,
    store::MailboxStore,
};

/// The two ends of one request: this node and the peer the transport
/// authenticated. Neither comes from the message.
#[derive(Debug, Clone, Copy)]
pub struct Peers<'a> {
    /// This node's identity, which a read proof is bound to.
    pub local: &'a PeerId,
    /// The authenticated sender of the request.
    pub remote: &'a PeerId,
}

/// The mailbox rules of `/pigeon/mailbox/1`.
#[derive(Clone)]
pub struct MailboxV1Service {
    registration: RegistrationService,
    reads: Arc<dyn MailboxAuth>,
    store: Arc<dyn MailboxStore>,
}

impl MailboxV1Service {
    /// Builds the service: `registration` answers `Register`, `reads` issues
    /// the read challenges and checks the proof of a `Get`, `store` holds the
    /// blobs a successful `Get` returns.
    #[must_use]
    pub fn new(
        registration: RegistrationService,
        reads: Arc<dyn MailboxAuth>,
        store: Arc<dyn MailboxStore>,
    ) -> Self {
        Self {
            registration,
            reads,
            store,
        }
    }

    /// Answers one request from `peers.remote`.
    #[must_use]
    pub fn handle(&self, peers: Peers<'_>, request: &Request) -> Response {
        match request {
            Request::Register(record) => self
                .registration
                .register(record)
                .error_code()
                .map_or(Response::Register, Response::Error),
            Request::Challenge(ChallengeRequest::MailboxRead(mailbox_id)) => self
                .reads
                .issue_challenge(mailbox_id, peers.remote)
                .map_or_else(denied, |nonce| Response::Challenge { nonce }),
            Request::Get(get) => self.get(peers, get),
            // Fail closed until the work that owns these requests lands.
            Request::Challenge(ChallengeRequest::IntroRead(_))
            | Request::Put(_)
            | Request::ReserveIntro(_)
            | Request::PutIntro(_)
            | Request::ReadIntro(_) => denied(),
        }
    }

    fn get(&self, peers: Peers<'_>, get: &Get) -> Response {
        let auth = GetAuthRequest::new(
            &get.mailbox_id,
            &get.auth_proof,
            &get.challenge_nonce,
            peers.local,
            peers.remote,
        );
        if self.reads.authorize_get(&auth) != AuthDecision::Allow {
            return denied();
        }
        match self
            .store
            .get(&get.mailbox_id, MAX_GET_BLOBS, MAX_GET_RESPONSE_BLOB_BYTES)
        {
            Ok(blobs) => Response::Get { blobs },
            Err(err) => {
                tracing::error!(%err, "get failed");
                Response::Error(ErrorCode::Internal)
            }
        }
    }
}

fn denied() -> Response {
    Response::Error(ErrorCode::Denied)
}

#[cfg(test)]
mod tests;
