// SPDX-License-Identifier: AGPL-3.0-only
//! The device-linking tests of the node (ADR 0025), one module per behaviour:
//!
//! - `wire`: the requests as bytes, the exact field lengths and the stream caps;
//! - `publish`: the checks of `PublishLinkingBundle`, the forgeries and the fetch;
//! - `limits`: the publish rate, the stored-account refusal, the global cap and
//!   the earmark of the linking reserve;
//! - `lifecycle`: retry, lifetime, close, the periodic sweep and the restart;
//! - `races`: interleavings under real threads;
//! - `confirm`: the names of a `ReadIntro` answer and `ConfirmLinkingIntro`;
//! - `refusal_cost`: what a refused publish costs, by operation counts;
//! - `hygiene`: the full-size provisioning, the log and disk hygiene, and the
//!   pins of the ADR 0025 item 12 node tests.
//!
//! The case A4 has its own file `linking_a4.rs` next to `main.rs`: a vector file
//! of `pigeon-crypto` names it. The helpers are `common::linking`, shared with
//! the introduction tests, and used here through `use crate::common`.

mod confirm;
mod hygiene;
mod lifecycle;
mod limits;
mod publish;
mod races;
mod refusal_cost;
mod wire;

use pigeon_proto::mailbox_v1::{ErrorCode, Response};

/// The answer of a request the node refuses as malformed or not allowed.
fn invalid() -> Response {
    Response::Error(ErrorCode::Invalid)
}

/// The answer of a request that exceeds a rate, a cap or the reserve.
fn quota() -> Response {
    Response::Error(ErrorCode::QuotaExceeded)
}
