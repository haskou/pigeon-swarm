// SPDX-License-Identifier: AGPL-3.0-only
//! Running directory requests off the event loop of the swarm.
//!
//! A directory request can verify an ML-DSA-65 signature and wait for the
//! database write lock (up to 5 seconds, ADR 0014 section 2.5, "The node write
//! path"). Run on the event loop it would stop every connection of the node, so
//! the request runs on the blocking pool and its answer comes back through a
//! channel to the loop, which owns the response channel of the stream.
//!
//! How many of these run at once is not bounded here: the per-connection
//! request bucket and the connection limits bound the arrivals, and the global
//! and per-peer limits on concurrent verifications are cards PS-397 and PS-399
//! (ADR 0014 section 2.5, residual iii).

use libp2p::request_response::ResponseChannel;
use pigeon_net::directory::{DirectoryRequest, DirectoryResponse, ErrorCode};
use tokio::sync::mpsc;

use crate::directory::{DirectoryService, Requester};

/// An answer ready to be sent on the stream it belongs to.
pub(super) struct Finished {
    pub(super) channel: ResponseChannel<DirectoryResponse>,
    pub(super) response: DirectoryResponse,
}

/// The directory service of a node, if it serves one, and the way its answers
/// return to the swarm loop.
pub(super) struct DirectoryJobs {
    service: Option<DirectoryService>,
    finished_sender: mpsc::UnboundedSender<Finished>,
    finished: mpsc::UnboundedReceiver<Finished>,
}

impl DirectoryJobs {
    /// A node that serves no directory: requests on the protocol get no answer.
    pub(super) fn none() -> Self {
        let (finished_sender, finished) = mpsc::unbounded_channel();
        Self {
            service: None,
            finished_sender,
            finished,
        }
    }

    /// Serve the directory with `service`.
    pub(super) fn serve(&mut self, service: DirectoryService) {
        self.service = Some(service);
    }

    /// Starts answering `request`. Without a service the channel is dropped,
    /// which ends the stream with no answer, as a request over the rate.
    pub(super) fn start(
        &self,
        requester: Requester,
        request: DirectoryRequest,
        channel: ResponseChannel<DirectoryResponse>,
    ) {
        let Some(service) = self.service.clone() else {
            return;
        };
        let finished = self.finished_sender.clone();
        tokio::spawn(async move {
            let response = run_blocking(move || service.handle(&requester, request)).await;
            // The loop owns the receiver; it is gone only when the node stops.
            let _ = finished.send(Finished {
                channel,
                response: sendable(response),
            });
        });
    }

    /// The next answer that is ready. Never ends: this struct keeps a sender.
    pub(super) async fn next_finished(&mut self) -> Option<Finished> {
        self.finished.recv().await
    }
}

/// `response`, or `INTERNAL` if it cannot be encoded within its caps (a store
/// that returned more than the protocol can carry).
fn sendable(response: DirectoryResponse) -> DirectoryResponse {
    if response.encode().is_ok() {
        response
    } else {
        tracing::error!("a directory answer does not fit the protocol caps");
        DirectoryResponse::error(ErrorCode::Internal)
    }
}

/// Runs `job` on the blocking pool. A job that panics (a store that broke an
/// invariant) is answered `INTERNAL` instead of leaving the stream unanswered.
async fn run_blocking(
    job: impl FnOnce() -> DirectoryResponse + Send + 'static,
) -> DirectoryResponse {
    tokio::task::spawn_blocking(job).await.unwrap_or_else(|_| {
        tracing::error!("a directory request panicked in the record store");
        DirectoryResponse::error(ErrorCode::Internal)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_job_that_panics_is_answered_internal() {
        let answer = run_blocking(|| panic!("a store broke an invariant")).await;
        assert_eq!(answer, DirectoryResponse::error(ErrorCode::Internal));
    }

    #[tokio::test]
    async fn a_job_that_returns_is_answered_as_it_says() {
        let answer = run_blocking(|| DirectoryResponse::stale(3)).await;
        assert_eq!(answer, DirectoryResponse::stale(3));
    }
}
