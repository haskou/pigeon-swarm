// SPDX-License-Identifier: AGPL-3.0-only
//! What both sides of device linking share (spec section 3.2, flow F06; ADR 0025 sections 2.4, 2.7
//! and 2.8.2): the writer of the provisioning payload and the grants it carries (`payload`,
//! `grants`), the writer of the one reply of the new device (`reply`; the strict readers of both
//! are in `pigeon_core::linking`), the sealing of the payload to the verified target
//! (`provisioning`), the [`LinkingError`] of the invitation, the offer and step four and the
//! [`SendError`] of the send of E9 (`error`, `send_error`), and the check E2, [`connect_to_node`]
//! (`connect`; `error` also holds `now_ms`, the one reading of the clock that stamps and checks a
//! bundle).
//!
//! The fixtures of the unit tests of both sides are in `test_support`, and the word scan of the
//! whole linking module is in `source_tests`.

mod connect;
mod error;
mod grants;
pub(crate) mod payload;
mod provisioning;
mod reply;
mod send_error;
#[cfg(test)]
pub(crate) use self::grants::plan_grants;
#[cfg(test)]
mod source_tests;
#[cfg(test)]
pub(crate) mod test_support;

pub use self::{
    connect::connect_to_node,
    error::LinkingError,
    grants::GrantError,
    payload::PayloadWriteError,
    reply::ReplyError,
    send_error::{OwnProfilePart, SendError},
};
pub(in crate::linking) use self::{
    error::{now_ms, sdk_error},
    provisioning::{Sealed, seal_provisioning},
};
pub(crate) use self::{
    grants::CarriedGrant,
    payload::GrantSender,
    provisioning::OwnDevice,
    reply::{ReplyBody, reply_error, write_reply},
};
