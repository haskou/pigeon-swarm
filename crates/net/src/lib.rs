// SPDX-License-Identifier: AGPL-3.0-only
//! Client-to-node transport over `libp2p`; node discovery and selection.
//!
//! [`directory`] holds the wire layer of `/pigeon/directory/0` (ADR 0014,
//! card PS-353): the typed requests and responses, the size caps checked
//! before anything is parsed, and the canonical-form rule. It does not touch
//! the network; the node's handlers sit on top of it.
//! [`mailbox_v1`] and [`directory::codec`] carry both protocols over `libp2p`,
//! one codec for the node side and one for the client side, so that
//! `pigeon-node` and `pigeon-sdk` share one copy (PS-161).
//! [`budget`] is the one ledger of bytes in flight that both codecs of the node
//! reserve from (ADR 0021 section 2.14).
//! The rest of the transport lands in later cards.

pub mod budget;
pub mod directory;
pub mod mailbox_v1;

#[cfg(test)]
mod test_io;
