// SPDX-License-Identifier: AGPL-3.0-only
//! The Pigeon Swarm node: `libp2p`, swarms, mailboxes, governance, administration.
//!
//! Skeleton (PS-015): public network only, the mailbox protocol
//! `/pigeon/mailbox/1`, an `SQLite` store and the `MailboxAuth` port.
//! PS-082 and PS-123 added a device-key `Get` and `Register` on the first
//! protocol, `/pigeon/mailbox/0`; PS-498 removed both with the v0 registry
//! (ADR 0021 section 2.12) and PS-585 removed that protocol altogether: it has
//! no protocol id, handler or codec, and a dial to it fails as an unsupported
//! protocol. The [`registry`] now holds the mailbox-key-signed registration record of ADR 0021
//! section 2.3 with its version floor and tombstone, and [`registration`] is the
//! `Register` rule of `/pigeon/mailbox/1` under the owner's admission policy.
//! The one-time [`challenge`] book stays. PS-527 serves `Register` and `Get` on
//! `/pigeon/mailbox/1` ([`mailbox_v1`], the `libp2p` codec in
//! `pigeon_net::mailbox_v1`, and [`read_auth`] for the
//! read proof under the mailbox key).
//! PS-515 serves the intro requests (`ReserveIntro`, `PutIntro`, `ReadIntro`) on
//! the same protocol over the [`intro`] queues, with the production adapters of
//! [`intro::adapters`] wired by [`mailbox_v1::wiring`], and an expiry sweep.
//! PS-497 serves `Put` on `/pigeon/mailbox/1` with the write-proof check of ADR
//! 0021 section 2.5 ([`mailbox_v1::write`], [`mailbox_v1::replay`],
//! [`mailbox_v1::replica`]); every stored blob keeps its proof ([`store`]); a
//! request the codec refuses is answered `INVALID` (`pigeon_net::mailbox_v1`); the forwarding
//! to peers and `--replicate` are gone.
//! PS-143 adds [`logging`]: the node's log filter, with the audited dependency
//! caps that `RUST_LOG` cannot raise.
//! PS-309 adds the directory [`records`] stores, starting with the `DeviceList`.
//! PS-353 adds the [`directory`] protocol `/pigeon/directory/0` over those stores.
//! PS-099 adds `pigeon-node health`: [`status`], [`status_file`] and
//! [`status_publisher`] on the node side, [`health`] on the checker side.

pub mod auth;
pub mod challenge;
pub mod config;
pub mod connection_gate;
pub mod directory;
pub mod health;
pub mod intro;
pub mod linking;
pub mod logging;
pub mod mailbox_v1;
pub mod node;
pub mod nonce_source;
pub mod read_auth;
pub mod records;
pub mod registration;
pub mod registry;
pub mod request_limiter;
pub mod status;
pub mod status_file;
pub mod status_publisher;
pub mod storage_policy;
pub mod store;

#[cfg(test)]
mod guide_tests;
