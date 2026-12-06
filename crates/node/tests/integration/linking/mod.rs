// SPDX-License-Identifier: AGPL-3.0-only
//! The device-linking tests of the node (ADR 0025), one module per behaviour: `wire`
//! (the requests as bytes, field lengths, stream caps), `publish` (the checks of
//! `PublishLinkingBundle`, forgeries and the fetch), `limits` (publish rate,
//! stored-account refusal, global cap, earmark), `lifecycle` (retry, lifetime, close,
//! sweep, restart), `races` (real threads), `confirm` (`ReadIntro` names and
//! `ConfirmLinkingIntro`), `refusal_cost` (operation counts) and `hygiene` (the
//! full-size provisioning, log and disk hygiene, the pins of ADR 0025 item 12).
//!
//! Case A4 has its own file `linking_a4.rs` next to `main.rs`: a vector file of
//! `pigeon-crypto` names it. The helpers are `common::linking`, shared with the
//! introduction tests.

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
