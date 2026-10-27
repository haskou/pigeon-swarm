// SPDX-License-Identifier: AGPL-3.0-only
//! The device-linking requests of `/pigeon/mailbox/1` (ADR 0025 §2.5): decoded
//! messages in, [`LinkingService`](crate::linking::LinkingService) calls, wire
//! answers out.
//!
//! **One answer shape per failure class** (ADR 0025 §2.5): a size, structure or
//! key-form failure is `INVALID`; every authenticity failure, an unknown or
//! expired temporary account and a refused close or fetch are `DENIED`; the
//! live caps and the publish rate are `QUOTA_EXCEEDED`; a `created_at_ms`
//! outside the window is `TimestampRefusedResponse` with the node's time. A
//! node that does not serve linking, and a node of a private network, answer
//! `DENIED`, exactly like a node without the service (ND1).
//!
//! No handler reads a peer id, a prefix or a node identity from the message:
//! they come from [`Peers`], which the transport filled.

use libp2p::PeerId;
use pigeon_proto::mailbox_v1::{
    CloseLinking, ErrorCode, FetchLinkingBundle, IntroQueueKey, LinkingBundleBytes, Response,
};

use super::{MailboxV1Service, Peers, denied};
use crate::linking::{CloseOutcome, PublishOutcome};

impl MailboxV1Service {
    /// Deletes the linking bundles whose grace ended, before an intro request
    /// reads their bindings (ADR 0025 §2.6.3, lazy expiry).
    pub(super) fn expire_linking(&self) {
        if let Some(linking) = &self.linking {
            linking.expire_due();
        }
    }

    /// `PublishLinkingBundle` (ADR 0025 §2.6.1).
    pub(super) fn publish_linking(
        &self,
        peers: Peers<'_>,
        bundle: &LinkingBundleBytes,
    ) -> Response {
        let Some(linking) = &self.linking else {
            return denied();
        };
        match linking.publish(bundle, peers.source) {
            PublishOutcome::Applied => Response::PublishLinkingBundle,
            PublishOutcome::Invalid => Response::Error(ErrorCode::Invalid),
            PublishOutcome::Denied => denied(),
            PublishOutcome::QuotaExceeded => Response::Error(ErrorCode::QuotaExceeded),
            PublishOutcome::TimestampRefused { node_time_ms } => {
                Response::TimestampRefused { node_time_ms }
            }
        }
    }

    /// `FetchLinkingBundle` (ADR 0025 §2.6.4).
    pub(super) fn fetch_linking(&self, fetch: &FetchLinkingBundle) -> Response {
        let Some(linking) = &self.linking else {
            return denied();
        };
        linking
            .fetch(&fetch.account_id)
            .map_or_else(denied, |bundle| Response::FetchLinkingBundle { bundle })
    }

    /// The `LINKING_CLOSE` challenge (ADR 0025 §2.6.5).
    pub(super) fn close_linking_challenge(
        &self,
        queue: &IntroQueueKey,
        remote: &PeerId,
    ) -> Response {
        let Some(linking) = &self.linking else {
            return denied();
        };
        linking
            .issue_close_challenge(queue, remote)
            .map_or_else(denied, |nonce| Response::Challenge { nonce })
    }

    /// `CloseLinking` (ADR 0025 §2.6.5).
    pub(super) fn close_linking(&self, peers: Peers<'_>, close: &CloseLinking) -> Response {
        let Some(linking) = &self.linking else {
            return denied();
        };
        match linking.close(close, peers.local, peers.remote) {
            CloseOutcome::Closed => Response::CloseLinking,
            CloseOutcome::Denied => denied(),
        }
    }
}
