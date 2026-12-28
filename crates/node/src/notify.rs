// SPDX-License-Identifier: AGPL-3.0-only
//! The node side of the new-message notice (ADR 0036): a client holds a stream
//! to the node and is told, one byte, that something was stored in its mailbox
//! or intro queue.
//!
//! - `hub`: the accepted streams, their caps (per connection by the stream
//!   layer, per mailbox with the replace rule, per prefix, per node), the one
//!   flag of each, and the close.
//! - `stream`: one stream from its nonce to its end; `auth`: the check of a
//!   subscribe, with the stand-in key for an id the node does not hold.
//! - `classes`: which connections may hold which protocol (rule 1).
//! - [`ClosingRegistry`]: a rotation or a removal closes the stream (rule 8).
//!
//! The landings that set a flag are in `mailbox_v1::write` and
//! `intro::service`; the connection count and the heartbeat rules are in
//! `pigeon_net::notify`.

mod auth;
mod classes;
mod closing_registry;
mod hub;
mod serving;
mod stream;

pub use auth::{Authorised, SubscribeAuth, SubscribeAuthSetupError};
pub use classes::{ConnectionClasses, RequestClass};
pub use closing_registry::ClosingRegistry;
pub use hub::{Admitted, NoCapacity, NoticeKey, NotifyHub, Place, Signal};
pub use serving::NotifyServing;

pub(crate) use stream::{Served, serve};

#[cfg(test)]
mod tests;
