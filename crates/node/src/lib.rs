// SPDX-License-Identifier: AGPL-3.0-only
//! The Pigeon Swarm node: `libp2p`, swarms, mailboxes, governance, administration.
//!
//! The node serves the mailbox protocol `/pigeon/mailbox/1` ([`mailbox_v1`], the
//! codec in `pigeon_net::mailbox_v1`) on the public network: [`registry`] and
//! [`registration`] (the `Register` rule of ADR 0021 section 2.3), [`read_auth`] and
//! the one-time [`challenge`] book, the `Put` write-proof check ([`mailbox_v1::write`],
//! [`mailbox_v1::replay`], [`mailbox_v1::replica`]) over the [`store`], and the
//! [`intro`] queues. The directory protocol `/pigeon/directory/0` ([`directory`])
//! runs over the [`records`] stores. A request the codec refuses is answered
//! `INVALID`.
//!
//! [`port_registry`] keeps the listeners of one process on distinct ports.
//! [`private_network`] decides which connections a private network accepts.
//! [`objects`] keeps the large objects that the owner stores.
//! [`forwarding`] decides about the paths that members carry for each other.
//! [`relay`] keeps places for nodes that nobody can reach, and asks for one at others.
//! [`punch`] decides about hole punching between two nodes that meet through a relay.
//!
//! [`logging`] holds the node's log filter, with the audited dependency caps that
//! `RUST_LOG` cannot raise. `pigeon-node health` is [`status`], [`status_file`] and
//! [`status_publisher`] on the node side and [`health`] on the checker side.

pub mod admission_cli;
pub mod admission_tokens;
pub mod auth;
pub mod bootstrap;
pub mod challenge;
pub mod config;
pub mod connection_gate;
mod daily_bytes;
mod data_plane;
pub mod directory;
mod flag_range;
pub mod forwarding;
pub mod health;
pub mod identity;
pub mod intro;
pub mod invitation_cli;
pub mod invitation_input;
pub mod invitation_intake;
pub mod linking;
mod listen_address;
pub mod logging;
pub mod mailbox_v1;
mod millis;
pub mod network_member_cli;
pub mod networks;
pub mod node;
pub mod node_proof;
pub mod nonce_source;
pub mod notify;
pub mod object_cli;
pub mod objects;
pub mod peer_cache;
pub mod port_registry;
pub mod private_network;
pub mod punch;
pub mod read_auth;
pub mod records;
pub mod registration;
pub mod registry;
pub mod relay;
pub mod request_limiter;
pub mod status;
pub mod status_file;
pub mod status_publisher;
pub mod storage_policy;
pub mod store;

#[cfg(test)]
mod error_causes_tests;
#[cfg(test)]
mod guide_tests;
