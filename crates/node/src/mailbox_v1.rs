// SPDX-License-Identifier: AGPL-3.0-only
//! What the node answers on `/pigeon/mailbox/1` (ADR 0021 section 2.12),
//! independent of the network: a [`Request`] in, a [`Response`] out.
//! - **`Register`** goes to the [`RegistrationService`] (section 2.3); **`Challenge`**
//!   issues a one-time nonce for any mailbox id, so it tells nothing about which
//!   mailboxes exist. **`Get`** is checked by the [`MailboxAuth`] port *before* the
//!   store is touched, so an unknown mailbox and a bad proof get the same answer.
//! - **`Put`** goes through the [`WriteService`] (section 2.5), **`ConfirmMailbox`**
//!   through the [`ConfirmService`] (sections 2.8 and 2.11).
//! - The intro requests go to the [`IntroService`] (section 2.7), the linking
//!   requests to the [`LinkingService`] (ADR 0025 section 2.5); without one, or on a
//!   private network, they are `DENIED`.
//!
//! A request that does not decode never reaches this service (`crate::node`). Every
//! refusal of a record or a read is one `DENIED`, so it tells a prober nothing about
//! which keys the node holds (section 2.3; rotation: `docs/guide/node.md`).

use std::sync::Arc;

use libp2p::PeerId;
use pigeon_platform::error_chain::chain_text;
use pigeon_proto::mailbox_v1::{
    ChallengeRequest, ErrorCode, Get, Request, Response,
    limits::{MAX_GET_BLOBS, MAX_GET_RESPONSE_BLOB_BYTES},
};

use crate::{
    auth::{AuthDecision, GetAuthRequest, MailboxAuth},
    challenge::Asker,
    connection_gate::SourceKeys,
    intro::IntroService,
    linking::LinkingService,
    networks::AccountProofs,
    notify::NotifyServing,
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
    /// The keys of the address the connection came from, as the connection gate
    /// cut them (its base prefix and, for a native IPv6 address, its `/48` and
    /// `/32`); `None` for a connection with no IP address (one we dialed, a name
    /// or an in-memory address). The requester of an intro ticket is its base
    /// prefix (ADR 0014 section 2.7), so a request without keys is never given a
    /// ticket nor stored.
    pub source: Option<SourceKeys>,
    /// Whether the node grants replica treatment to the authenticated `remote`
    /// ([`replica::ReplicaPeers`], ADR 0021 section 2.5). Decided by the node
    /// from its configuration, never from the message.
    pub replica_treatment: bool,
}

impl Peers<'_> {
    /// The remote peer and its source keys, as the challenge book counts a request.
    #[must_use]
    pub const fn asker(&self) -> Asker {
        Asker {
            peer: *self.remote,
            source: self.source,
        }
    }
}

/// The mailbox rules of `/pigeon/mailbox/1`.
#[derive(Clone)]
pub struct MailboxV1Service {
    registration: RegistrationService,
    reads: Arc<dyn MailboxAuth>,
    writes: WriteService,
    store: Arc<dyn MailboxStore>,
    /// The intro queues, when this node serves them.
    intro: Option<Arc<IntroService>>,
    /// The temporary linking bundles, when this node serves linking.
    linking: Option<Arc<LinkingService>>,
    /// The mailbox confirm (ADR 0021 section 2.8); the production wiring
    /// always serves one.
    confirms: Option<Arc<ConfirmService>>,
    /// The notify streams of the mailboxes and intro queues, when this node
    /// serves them (ADR 0036).
    notify: Option<NotifyServing>,
    /// The proofs of an account on a connection, when this node takes them (ADR
    /// 0039).
    account_proofs: Option<AccountProofs>,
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
            notify: None,
            account_proofs: None,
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

    /// Serves the notify streams (`/pigeon/mailbox-notify/1` and
    /// `/pigeon/intro-notify/1`) with `notify`. Without this the node drops
    /// every notify stream unread. The service only carries it: the node
    /// serves the streams, and the landings that wake them are in the write
    /// service and the intro service.
    #[must_use]
    pub fn serving_notify(mut self, notify: NotifyServing) -> Self {
        self.notify = Some(notify);
        self
    }

    /// Serves the challenges of the account proofs with `proofs`, with which the node
    /// also checks a proof. Without this they are `DENIED` and every proof fails.
    #[must_use]
    pub fn serving_account_proofs(mut self, proofs: AccountProofs) -> Self {
        self.account_proofs = Some(proofs);
        self
    }

    /// What this node takes the account proofs with, if anything.
    #[must_use]
    pub const fn account_proofs(&self) -> Option<&AccountProofs> {
        self.account_proofs.as_ref()
    }

    /// The notify service this node was given, if any.
    #[must_use]
    pub const fn notify(&self) -> Option<&NotifyServing> {
        self.notify.as_ref()
    }

    /// Answers one request from `peers.remote`.
    #[must_use]
    pub fn handle(&self, peers: Peers<'_>, request: &Request) -> Response {
        match request {
            Request::Register(register) => self
                .registration
                .register(register, peers.source)
                .error_code()
                .map_or(Response::Register, Response::Error),
            Request::Challenge(ChallengeRequest::MailboxRead(mailbox_id)) => self
                .reads
                .issue_challenge(mailbox_id, &peers.asker())
                .map_or_else(denied, |nonce| Response::Challenge { nonce }),
            Request::Get(get) => self.get(peers, get),
            Request::Challenge(ChallengeRequest::IntroRead(queue)) => {
                self.intro_read_challenge(queue, &peers.asker())
            }
            Request::ReserveIntro(reserve) => self.reserve_intro(peers, reserve),
            Request::PutIntro(put) => self.put_intro(peers, put),
            Request::ReadIntro(read) => self.read_intro(peers, read),
            Request::Put(put) => self.writes.put(peers.replica_treatment, put),
            // ADR 0025 §2.5: the linking requests of device linking.
            Request::PublishLinkingBundle(bundle) => self.publish_linking(peers, bundle),
            Request::FetchLinkingBundle(fetch) => self.fetch_linking(fetch),
            Request::CloseLinking(close) => self.close_linking(peers, close),
            // ADR 0025 §2.8.3: the confirm of the temporary intro queue.
            Request::ConfirmLinkingIntro(confirm) => self.confirm_linking_intro(peers, confirm),
            Request::Challenge(ChallengeRequest::LinkingClose(queue)) => {
                self.close_linking_challenge(queue, &peers.asker())
            }
            // ADR 0039 section 2.1: the same answer for every account.
            Request::Challenge(ChallengeRequest::NetworkAccess(account_id)) => self
                .account_proofs
                .as_ref()
                .and_then(|proofs| proofs.challenge(account_id, &peers.asker()))
                .map_or_else(denied, |nonce| Response::Challenge { nonce }),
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
                tracing::error!(error = %chain_text(&err), "get failed");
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
