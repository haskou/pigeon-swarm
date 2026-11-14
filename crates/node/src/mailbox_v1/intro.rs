// SPDX-License-Identifier: AGPL-3.0-only
//! The intro requests of `/pigeon/mailbox/1` (ADR 0021 section 2.7): decoded
//! messages in, [`IntroService`](crate::intro::IntroService) calls, wire
//! answers out.
//!
//! **No replica rule is checked here.** The wire messages of the intro requests
//! have no replica field (`PutIntro` says so in `pigeon-proto`), so a client
//! that sets one sends a field the decoder does not know and the request is
//! refused at decode, before it reaches this service (the canonical-form check
//! of `pigeon_proto::mailbox_v1`). An intro write never has replica treatment
//! because the message cannot say it has.
//!
//! **One answer shape.** `ReserveIntro`, `ReadIntro`, `ConfirmIntro` and
//! `ConfirmLinkingIntro` refuse as `DENIED`;
//! `PutIntro` refuses as `DENIED` and, for a blob that does not fit after its
//! ticket was spent, as `QUOTA_EXCEEDED` (section 2.7 step 2). A store failure
//! is `INTERNAL`; it is logged without the request.

use libp2p::PeerId;
use pigeon_proto::mailbox_v1::{
    ConfirmIntro, ConfirmLinkingIntro, ErrorCode, IntroQueueKey, PutIntro, ReadIntro, ReserveIntro,
    Response,
};

use super::{MailboxV1Service, Peers, denied};
use crate::intro::{ConfirmOutcome, PutOutcome, ReadOutcome, Requester, ReserveOutcome};

impl MailboxV1Service {
    /// The nonce of an "intro read" challenge for `queue`, for any queue key.
    pub(super) fn intro_read_challenge(&self, queue: &IntroQueueKey, remote: &PeerId) -> Response {
        self.intro
            .as_ref()
            .and_then(|intro| intro.issue_read_challenge(queue, remote))
            .map_or_else(denied, |nonce| Response::Challenge { nonce })
    }

    /// `ReserveIntro`: a ticket, or `DENIED`.
    pub(super) fn reserve_intro(&self, peers: Peers<'_>, reserve: &ReserveIntro) -> Response {
        self.expire_linking();
        let (Some(intro), Some(requester)) = (&self.intro, requester_of(peers)) else {
            return denied();
        };
        match intro.reserve(reserve, &requester) {
            ReserveOutcome::Ticket(ticket) => Response::ReserveIntro { ticket },
            ReserveOutcome::Denied => denied(),
        }
    }

    /// `PutIntro`: stored, `DENIED` or `QUOTA_EXCEEDED`.
    pub(super) fn put_intro(&self, peers: Peers<'_>, put: &PutIntro) -> Response {
        self.expire_linking();
        let (Some(intro), Some(requester)) = (&self.intro, requester_of(peers)) else {
            return denied();
        };
        match intro.put(put, &requester) {
            Ok(PutOutcome::Stored) => Response::PutIntro,
            Ok(PutOutcome::Denied) => denied(),
            Ok(PutOutcome::QuotaExceeded) => Response::Error(ErrorCode::QuotaExceeded),
            Err(error) => internal(&error, "put_intro failed"),
        }
    }

    /// `ReadIntro`: the blobs, or `DENIED`.
    pub(super) fn read_intro(&self, peers: Peers<'_>, read: &ReadIntro) -> Response {
        self.expire_linking();
        let Some(intro) = &self.intro else {
            return denied();
        };
        match intro.read(read, peers.remote) {
            Ok(ReadOutcome::Blobs(blobs)) => {
                let (names, blobs) = blobs
                    .into_iter()
                    .map(|blob| (blob.name, blob.bytes))
                    .unzip();
                Response::ReadIntro { blobs, names }
            }
            Ok(ReadOutcome::Denied) => denied(),
            Err(error) => internal(&error, "read_intro failed"),
        }
    }

    /// `ConfirmLinkingIntro`: the named blobs of the temporary queue deleted,
    /// or `DENIED` (ADR 0025 section 2.8.3). Expired invitations are closed
    /// first, so a confirm after the end of the grace finds no binding even
    /// before the periodic sweep has run.
    pub(super) fn confirm_linking_intro(
        &self,
        peers: Peers<'_>,
        confirm: &ConfirmLinkingIntro,
    ) -> Response {
        self.expire_linking();
        let Some(intro) = &self.intro else {
            return denied();
        };
        match intro.confirm_linking(confirm, peers.remote) {
            Ok(ConfirmOutcome::Confirmed) => Response::ConfirmLinkingIntro,
            Ok(ConfirmOutcome::Denied) => denied(),
            Err(error) => internal(&error, "confirm_linking_intro failed"),
        }
    }
}

impl MailboxV1Service {
    /// `ConfirmIntro`: the named blobs of a device's own intro queue deleted,
    /// or `DENIED` (ADR 0021 section 2.7). The answer is the same empty one
    /// whether a named blob was held or not.
    pub(super) fn confirm_intro(&self, peers: Peers<'_>, confirm: &ConfirmIntro) -> Response {
        let Some(intro) = &self.intro else {
            return denied();
        };
        match intro.confirm_intro(confirm, peers.remote) {
            Ok(ConfirmOutcome::Confirmed) => Response::ConfirmIntro,
            Ok(ConfirmOutcome::Denied) => denied(),
            Err(error) => internal(&error, "confirm_intro failed"),
        }
    }
}

/// Who asks: the source prefix the gate cut and the peer the transport
/// authenticated. `None` without a prefix.
fn requester_of(peers: Peers<'_>) -> Option<Requester> {
    Some(Requester {
        prefix: peers.source?,
        peer: *peers.remote,
    })
}

fn internal(error: &crate::intro::IntroStoreError, what: &str) -> Response {
    tracing::error!(%error, "{what}");
    Response::Error(ErrorCode::Internal)
}
