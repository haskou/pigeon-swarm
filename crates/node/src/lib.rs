// SPDX-License-Identifier: AGPL-3.0-only
//! The Pigeon Swarm node: `libp2p`, swarms, mailboxes, governance, administration.
//!
//! Skeleton (PS-015): public network only, the mailbox protocol
//! `/pigeon/mailbox/0`, an `SQLite` store and the `MailboxAuth` port.
//! PS-082 implements the port: a `Get` must answer a one-time [`challenge`]
//! with a signature by the mailbox key ([`challenge_auth`]), and the keys live
//! in the [`registry`].
//! PS-123 adds `Register`: a mailbox is registered over the wire with a proof
//! of possession of its key, subject to the owner's [`registration`] policy.
//! PS-143 adds [`logging`]: the node's log filter, with the audited dependency
//! caps that `RUST_LOG` cannot raise.
//! PS-309 adds the directory [`records`] stores, starting with the `DeviceList`.
//! PS-353 adds the [`directory`] protocol `/pigeon/directory/0` over those stores.
//! PS-099 adds `pigeon-node health`: [`status`], [`status_file`] and
//! [`status_publisher`] on the node side, [`health`] on the checker side.

pub mod auth;
pub mod challenge;
pub mod challenge_auth;
pub mod codec;
pub mod config;
pub mod connection_gate;
pub mod directory;
pub mod health;
pub mod intro;
pub mod logging;
pub mod node;
pub mod nonce_source;
pub mod records;
pub mod registration;
pub mod registry;
pub mod request_limiter;
pub mod service;
pub mod status;
pub mod status_file;
pub mod status_publisher;
pub mod store;

#[cfg(test)]
mod guide_tests;
