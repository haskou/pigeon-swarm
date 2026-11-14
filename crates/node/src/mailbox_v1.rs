// SPDX-License-Identifier: AGPL-3.0-only
//! What the node answers on `/pigeon/mailbox/1` (ADR 0021 section 2.12),
//! independent of the network: a [`Request`] in, a [`Response`] out.
//!
//! This service answers these requests:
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
//! - **`Put`** goes through the [`WriteService`] (ADR 0021 section 2.5): the
//!   replica flag, the timestamp, the registration, the digest and the write
//!   signature, the replay checks and then the quota, in that order, with
//!   nothing stored before the proof verified.
//! - **`ReserveIntro`**, **`PutIntro`**, **`ReadIntro`**,
//!   **`ConfirmLinkingIntro`** and the `Challenge` with the purpose "intro
//!   read" are handed to the [`IntroService`] when the node serves intro queues
//!   (ADR 0021 section 2.7, ADR 0025 section 2.8.3). Without one they are
//!   answered `DENIED`. A confirm finds a binding only for a temporary queue the
//!   [`LinkingService`] opened, so on a node that does not serve device linking
//!   it is always `DENIED`.
//! - **`ConfirmMailbox`** goes through the [`ConfirmService`] (ADR 0021
//!   sections 2.8 and 2.11): the registration, the window, one signature check
//!   against the mailbox key (or a stand-in key for an unknown mailbox), then
//!   the delete, the floor and the confirmed set as one step. Without a confirm
//!   service it is `DENIED`.
//! - **`ConfirmIntro`** is handed to the [`IntroService`] (ADR 0021 section
//!   2.7): the nonce, the custodian's device key, one signature check, then the
//!   delete of the named blobs of the oldest read window. Without one it is
//!   `DENIED`.
//! - **`PublishLinkingBundle`**, **`FetchLinkingBundle`**, **`CloseLinking`**
//!   and the `Challenge` with the purpose "linking close" are handed to the
//!   [`LinkingService`] when the node serves
//!   device linking (ADR 0025 section 2.5). Without one, and on a node of a
//!   private network, they are answered `DENIED` (ND1).
//!
//! **A request that does not decode** (too large, malformed, not canonical, a
//! challenge for the intro ticket purpose) never reaches this service: the codec
//! hands the node a [`WireRequest::Refused`](pigeon_net::mailbox_v1::WireRequest) and
//! the node answers `INVALID` for every such failure (`crate::node`).
//!
//! **One answer shape for refusals.** Every reason a record or a read is
//! refused is `DENIED`: a version at or below the floor, a tombstone, the held
//! version with other bytes and a signature that does not verify (a record),
//! and an unknown mailbox, a bad proof and a foreign or spent challenge (a
//! read). The signature is checked first and the floor after it (section 2.3),
//! so a record that fails both reads as a bad signature, and a distinct code for
//! "version not above the floor" would tell a prober that is not the owner which
//! mailbox keys the node holds or held. A client that must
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
    connection_gate::SourcePrefix,
    intro::IntroService,
    linking::LinkingService,
    registration::RegistrationService,
    store::MailboxStore,
};

pub mod confirm;
mod intro;
mod linking;
pub mod replay;
pub mod replica;
pub mod wiring;
pub mod write;

pub use confirm::{ConfirmParts, ConfirmService, ConfirmSetupError};
pub use write::{WriteParts, WriteService, WriteSetupError};

/// The two ends of one request: this node and the peer the transport
/// authenticated. Neither comes from the message.
#[derive(Debug, Clone, Copy)]
pub struct Peers<'a> {
    /// This node's identity, which a read proof is bound to.
    pub local: &'a PeerId,
    /// The authenticated sender of the request.
    pub remote: &'a PeerId,
    /// The network prefix of the address the connection came from, as the
    /// connection gate cut it; `None` for a connection with no IP address (one
    /// we dialed, a name or an in-memory address). The requester of an intro
    /// ticket is this prefix (ADR 0014 section 2.7), so a request without one
    /// is never given a ticket nor stored.
    pub source: Option<SourcePrefix>,
    /// Whether the node grants replica treatment to the authenticated `remote`
    /// ([`replica::ReplicaPeers`], ADR 0021 section 2.5). Decided by the node
    /// from its configuration, never from the message.
    pub replica_treatment: bool,
}

/// The mailbox rules of `/pigeon/mailbox/1`.
#[derive(Clone)]
pub struct MailboxV1Service {
    registration: RegistrationService,
    reads: Arc<dyn MailboxAuth>,
    writes: WriteService,
    store: Arc<dyn MailboxStore>,
    /// The intro queues, when this node serves them (PS-515).
    intro: Option<Arc<IntroService>>,
    /// The temporary linking bundles, when this node serves linking (PS-610).
    linking: Option<Arc<LinkingService>>,
    /// The mailbox confirm (ADR 0021 section 2.8); the production wiring
    /// always serves one.
    confirms: Option<Arc<ConfirmService>>,
}

impl MailboxV1Service {
    /// Builds the service: `registration` answers `Register`, `reads` issues
    /// the read challenges and checks the proof of a `Get`, `writes` checks and
    /// stores a `Put`, `store` holds the blobs a successful `Get` returns.
    #[must_use]
    pub fn new(
        registration: RegistrationService,
        reads: Arc<dyn MailboxAuth>,
        writes: WriteService,
        store: Arc<dyn MailboxStore>,
    ) -> Self {
        Self {
            registration,
            reads,
            writes,
            store,
            intro: None,
            linking: None,
            confirms: None,
        }
    }

    /// Serves `ConfirmMailbox` with `confirms`. Without this it is `DENIED`
    /// and nothing is deleted.
    #[must_use]
    pub fn serving_confirms(mut self, confirms: Arc<ConfirmService>) -> Self {
        self.confirms = Some(confirms);
        self
    }

    /// Serves the intro requests (`ReserveIntro`, `PutIntro`, `ReadIntro`,
    /// `ConfirmLinkingIntro` and the intro read challenge) with `intro`.
    /// Without this they are `DENIED`.
    #[must_use]
    pub fn serving_intro(mut self, intro: Arc<IntroService>) -> Self {
        self.intro = Some(intro);
        self
    }

    /// Serves the device-linking requests (`PublishLinkingBundle`,
    /// `FetchLinkingBundle`, `CloseLinking` and the `LinkingClose` challenge)
    /// with `linking` (ADR 0025 §2.5). Without this they are `DENIED`, like
    /// every linking request on a private-network node (ND1).
    #[must_use]
    pub fn serving_linking(mut self, linking: Arc<LinkingService>) -> Self {
        self.linking = Some(linking);
        self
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
            Request::Challenge(ChallengeRequest::IntroRead(queue)) => {
                self.intro_read_challenge(queue, peers.remote)
            }
            Request::ReserveIntro(reserve) => self.reserve_intro(peers, reserve),
            Request::PutIntro(put) => self.put_intro(peers, put),
            Request::ReadIntro(read) => self.read_intro(peers, read),
            Request::Put(put) => self.writes.put(peers.replica_treatment, put),
            // ADR 0025 §2.5: the linking requests of device linking (PS-610).
            Request::PublishLinkingBundle(bundle) => self.publish_linking(peers, bundle),
            Request::FetchLinkingBundle(fetch) => self.fetch_linking(fetch),
            Request::CloseLinking(close) => self.close_linking(peers, close),
            // ADR 0025 §2.8.3: the confirm of the temporary intro queue (PS-827).
            Request::ConfirmLinkingIntro(confirm) => self.confirm_linking_intro(peers, confirm),
            Request::Challenge(ChallengeRequest::LinkingClose(queue)) => {
                self.close_linking_challenge(queue, peers.remote)
            }
            // ADR 0021 §2.8, §2.11: the mailbox confirm.
            Request::ConfirmMailbox(confirm) => self
                .confirms
                .as_ref()
                .map_or_else(denied, |confirms| confirms.confirm(confirm)),
            // ADR 0021 §2.7: the intro confirm of a device's own queue.
            Request::ConfirmIntro(confirm) => self.confirm_intro(peers, confirm),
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
