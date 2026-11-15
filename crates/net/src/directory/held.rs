// SPDX-License-Identifier: AGPL-3.0-only
//! What the node side of `/pigeon/directory/0` holds budget for (PS-1215,
//! holder SL-HOLD-PS1215 P5 and P6): a request that carries the [`Reserve`]
//! taken when its first byte was read, and an answer that carries whatever
//! keeps its bytes in the response budget until it has been written. The same
//! shapes as the mailbox protocol (`crate::mailbox_v1`), so the two protocols
//! release in the one way.
//!
//! Both values travel through `libp2p` like any request and response, and the
//! library drops them when it is done with them: after the node answers or
//! drops the request, after the answer is written, or when a stream times out,
//! is reset or closes. Dropping them is the release (see
//! [`ByteBudget`](crate::budget::ByteBudget)), so no path needs code of its own.

use std::fmt;

use super::{DirectoryRequest, DirectoryResponse};
use crate::budget::Reserve;

/// What the node codec reads (and what a client that uses the node's codec
/// writes: [`From<DirectoryRequest>`]).
#[derive(Debug)]
pub enum DirectoryNodeRequest {
    /// A stream that held a request, or the bytes that are not one
    /// ([`DirectoryRequest::Unreadable`]). `reserve` is the read reserve of a
    /// request that decoded: the caller keeps it for as long as it keeps the
    /// request. An unreadable request holds none, its bytes are already gone. A
    /// client that writes a request holds none.
    Wire {
        /// The request.
        request: DirectoryRequest,
        /// The bytes of the read budget the request holds.
        reserve: Option<Reserve>,
    },
    /// The first byte of the stream named a request that does not fit the read
    /// budget. No other byte was read; the node drops the stream unanswered.
    OverBudget,
}

impl From<DirectoryRequest> for DirectoryNodeRequest {
    fn from(request: DirectoryRequest) -> Self {
        Self::Wire {
            request,
            reserve: None,
        }
    }
}

/// A response the node writes, with what it holds until it has been written.
///
/// An answer is built with [`DirectoryAnswer::held`] and so cannot exist
/// without naming what it holds. The hold is dropped when the codec's
/// `write_response` returns or its future is dropped.
pub struct DirectoryAnswer {
    response: DirectoryResponse,
    hold: Option<Box<dyn Send>>,
}

impl DirectoryAnswer {
    /// `response`, kept in the budget by `hold` until the answer is dropped.
    #[must_use]
    pub fn held(response: DirectoryResponse, hold: impl Send + 'static) -> Self {
        Self {
            response,
            hold: Some(Box::new(hold)),
        }
    }

    /// A response read from a stream: it holds nothing, the reader that takes
    /// it owns its bytes.
    pub(super) const fn received(response: DirectoryResponse) -> Self {
        Self {
            response,
            hold: None,
        }
    }

    /// The response.
    #[must_use]
    pub const fn response(&self) -> &DirectoryResponse {
        &self.response
    }

    /// The response, which releases the hold.
    #[must_use]
    pub fn into_response(self) -> DirectoryResponse {
        self.response
    }

    /// Splits the answer into the response and what it holds, for the codec,
    /// which keeps the hold for the length of the write.
    pub(super) fn into_parts(self) -> (DirectoryResponse, Option<Box<dyn Send>>) {
        (self.response, self.hold)
    }
}

impl fmt::Debug for DirectoryAnswer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DirectoryAnswer")
            .field("response", &self.response)
            .field("held", &self.hold.is_some())
            .finish()
    }
}
