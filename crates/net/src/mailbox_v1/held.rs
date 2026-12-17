// SPDX-License-Identifier: AGPL-3.0-only
//! What the node side of `/pigeon/mailbox/1` holds budget for: a request that
//! carries the [`Reserve`] taken when its first byte was read, and an answer
//! that carries whatever keeps its bytes in the response budget until it has
//! been written.
//!
//! Both values travel through `libp2p` like any request and response, and the
//! library drops them when it is done with them: after the node answers or
//! drops the request, after the answer is written, or when a stream times out,
//! is reset or closes. Dropping them is the release (see
//! [`ByteBudget`](super::ByteBudget)), so no path needs code of its own.

use std::fmt;

use pigeon_proto::mailbox_v1::{ErrorCode, Request, Response};

use super::{Reserve, WireRequest};

/// What the node codec reads (and what a client that uses the node's codec
/// writes: [`From<Request>`]).
#[derive(Debug)]
#[expect(
    clippy::large_enum_variant,
    reason = "one value per stream, moved once from the codec to the node loop; a `Register` that carries a token is the \
              largest request, and a box would be one allocation for every request"
)]
pub enum NodeRequest {
    /// A stream that held a request, or the reason it did not. `reserve` is the
    /// read reserve of a request that decoded: the caller keeps it for as long
    /// as it keeps the request. A refused request holds none, its bytes are
    /// already gone. A client that writes a request holds none.
    Wire {
        /// The request, or the reason it is not one.
        wire: WireRequest,
        /// The bytes of the read budget the request holds.
        reserve: Option<Reserve>,
    },
    /// The first byte of the stream named a request that does not fit the
    /// read budget. No other byte was read; the node answers `INTERNAL`.
    OverBudget,
}

impl From<WireRequest> for NodeRequest {
    fn from(wire: WireRequest) -> Self {
        Self::Wire {
            wire,
            reserve: None,
        }
    }
}

impl From<Request> for NodeRequest {
    fn from(request: Request) -> Self {
        WireRequest::from(request).into()
    }
}

/// A response the node writes, with what it holds until it has been written.
///
/// A response of any size is built with [`Answer::held`] and so cannot exist
/// without naming what it holds; the answers that are one error code and
/// nothing else are [`Answer::inline`]. The hold is dropped when the codec's
/// `write_response` returns or its future is dropped.
pub struct Answer {
    response: Response,
    hold: Option<Box<dyn Send>>,
}

impl Answer {
    /// `response`, kept in the budget by `hold` until the answer is dropped.
    #[must_use]
    pub fn held(response: Response, hold: impl Send + 'static) -> Self {
        Self {
            response,
            hold: Some(Box::new(hold)),
        }
    }

    /// An answer that is one error code: 56 bytes at most, which the node
    /// counts in the bound of its inline refusals instead of reserving them.
    #[must_use]
    pub const fn inline(code: ErrorCode) -> Self {
        Self {
            response: Response::Error(code),
            hold: None,
        }
    }

    /// A response read from a stream: it holds nothing, the reader that
    /// takes it owns its bytes.
    pub(super) const fn received(response: Response) -> Self {
        Self {
            response,
            hold: None,
        }
    }

    /// The response.
    #[must_use]
    pub const fn response(&self) -> &Response {
        &self.response
    }

    /// The response, which releases the hold.
    #[must_use]
    pub fn into_response(self) -> Response {
        self.response
    }

    /// Splits the answer into the response and what it holds, for the codec,
    /// which keeps the hold for the length of the write.
    pub(super) fn into_parts(self) -> (Response, Option<Box<dyn Send>>) {
        (self.response, self.hold)
    }
}

impl fmt::Debug for Answer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Answer")
            .field("response", &self.response)
            .field("held", &self.hold.is_some())
            .finish()
    }
}
