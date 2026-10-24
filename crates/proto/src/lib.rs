// SPDX-License-Identifier: AGPL-3.0-only
//! Versioned network types (protobuf via `prost`), shared by node and client.
//!
//! Every type that arrives from the network is size-checked here, before any
//! other code sees it (spec §4.5 and the handbook rule "everything from the
//! network is validated against size limits before processing").
//!
//! Module graph, without cycles: `limits` ← `error` ← `mailbox_id` ←
//! [`challenge`] ← [`mailbox`]. The first three are crate-private; their items
//! are public through re-exports in [`challenge`] and [`mailbox`].
//!
//! [`identity_records`] holds the identity records of spec §3.1 (`IdentityDoc`,
//! `DeviceList`, `Profile`): their signing domains, the canonical bytes the
//! identity signs and their protobuf form (PS-020). It depends on nothing
//! else in the crate.
//!
//! [`directory`] holds the messages of `/pigeon/directory/0` that a device
//! signs with its authentication key (ADR 0014: the static device bundle and
//! the one-time prekey batch), their signing domains and caps (PS-310). It
//! depends only on [`identity_records`] for the shared lengths.
//!
//! `signing_domains` (tests only) is the registry of the domain prefixes signed
//! with the device auth key and checks that no two are prefix-related (ADR 0001
//! §2.3, addendum A4).

pub mod challenge;
pub mod directory;
mod error;
pub mod identity_records;
mod limits;
pub mod mailbox;
mod mailbox_id;
#[cfg(test)]
mod signing_domains;
