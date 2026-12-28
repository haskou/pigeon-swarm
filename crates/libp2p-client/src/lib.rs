// SPDX-License-Identifier: AGPL-3.0-only
//! The libp2p adapters of the node ports of `pigeon-sdk` (ADR 0028 section 2.4): the native client's
//! connection to a node.
//!
//! [`libp2p_node`] speaks `/pigeon/mailbox/1` with one type per connection class (ADR 0021 section
//! 2.13) and [`directory_node`] speaks `/pigeon/directory/0` (ADR 0014); both run over [`transport`],
//! which proposes the ids of an [`offer`] and refuses a node that serves nothing at or above the
//! version floor (ADR 0012 section 10.2, row V10).
//! This crate and `pigeon-net` are the only client crates that name `libp2p`.
//!
//! The crate holds no rule and mints no permit: the witnesses the port methods take are made inside
//! `pigeon-sdk` alone, and the proofs of the device key are signed by the `IntroSigner` and the
//! `AccessSigner` a caller hands over.

#![deny(missing_docs, clippy::exhaustive_enums, clippy::exhaustive_structs)]

pub mod connector;
pub mod directory_node;
mod learn;
pub mod libp2p_node;
mod notify;
pub mod offer;
pub mod resolve;
pub mod transport;

pub use connector::Libp2pConnector;
pub use learn::Libp2pNodeProbe;
