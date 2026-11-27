// SPDX-License-Identifier: AGPL-3.0-only
//! What both sides of device linking share (spec section 3.2, flow F06; ADR
//! 0025 sections 2.4, 2.7 and 2.8.2):
//!
//! - `payload` and `grants`: the layout of the provisioning payload, its
//!   writer and its strict reader, and the grants it carries;
//! - `reply`: the one reply of the new device, written and read in one place;
//! - `provisioning`: the sealing of the payload to the verified target;
//! - `error` and `send_error`: the [`LinkingError`] of the invitation, the offer
//!   and step four, and the [`SendError`] of the send of E9 (the sealing in
//!   `provisioning` is part of that send);
//! - `connect`: the check E2, [`connect_to_node`]; `error` also holds `now_ms`,
//!   the one reading of the clock that stamps and checks a bundle.
//!
//! The fixtures of the unit tests of both sides are in `test_support` (and the
//! files of `tests/`, which the integration tests compile too), and the word
//! scan of the whole linking module is in `source_tests`.

mod connect;
mod error;
mod grants;
pub mod payload;
mod provisioning;
mod reply;
mod send_error;
#[cfg(test)]
mod source_tests;
#[cfg(test)]
pub(crate) mod test_support;

pub use self::{
    connect::connect_to_node,
    error::LinkingError,
    grants::{CarriedGrant, GrantError, GrantPlan, ReceivedCarriedGrant, plan_grants},
    payload::{GrantSender, PayloadError, ProvisioningPayload, parse_payload},
    provisioning::OwnDevice,
    reply::{
        ConfirmedReply, ParsedReply, REPLY_VERSION, ReplyBody, ReplyError, parse_reply,
        read_padded_reply, write_reply,
    },
    send_error::{OwnProfilePart, SendError},
};
pub(in crate::linking) use self::{
    error::{now_ms, sdk_error},
    provisioning::{Sealed, seal_provisioning},
};
