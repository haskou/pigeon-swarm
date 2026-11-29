// SPDX-License-Identifier: AGPL-3.0-only
//! How the one request of a round ended, read from the answer of the node.
//! Moved out of `engine.rs` with no change of behaviour.

use std::{future::Future, time::Duration};

use pigeon_proto::directory::ErrorCode;

use crate::error::TransportError;

/// How a request ended.
pub(super) enum Sent {
    Accepted,
    Stale {
        reported: Option<u64>,
    },
    Conflict,
    /// Another refusal of the node.
    Refused(TransportError),
    /// No answer: a failure on the wire, or the window ran out.
    Unanswered(Option<TransportError>),
}

/// How `request` ended, waiting at most `window` when a linking bounds it.
pub(super) async fn answered_within<T>(
    window: Option<Duration>,
    request: impl Future<Output = Result<T, TransportError>>,
) -> Sent {
    let answer = match window {
        Some(remaining) => match tokio::time::timeout(remaining, request).await {
            Ok(answer) => answer,
            Err(_) => return Sent::Unanswered(None),
        },
        None => request.await,
    };
    match answer {
        Ok(_) => Sent::Accepted,
        Err(TransportError::DirectoryRefused {
            code: ErrorCode::Stale,
            current,
        }) => Sent::Stale { reported: current },
        Err(TransportError::DirectoryRefused {
            code: ErrorCode::Conflict,
            ..
        }) => Sent::Conflict,
        Err(error @ TransportError::DirectoryRefused { .. }) => Sent::Refused(error),
        Err(error) => Sent::Unanswered(Some(error)),
    }
}
