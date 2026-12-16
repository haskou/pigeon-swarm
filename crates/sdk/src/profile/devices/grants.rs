// SPDX-License-Identifier: AGPL-3.0-only
//! The write grants of the profile (ADR 0021 section 2.5; spec sections 3.8.11
//! and 4.5.5; rows G1 to G11 and W10 of section 3.2.1).
//!
//! [`gate`] is the one place that decides whether a grant is kept, held or
//! dropped, on every path: received on a session, sent by a sibling, the
//! confirmation of a held grant (`device_send/grant_confirm.rs`) and offered by
//! this device. The other modules carry what it decides on:
//! `directory/address.rs` (the one construction of the sender address a grant
//! is stored under, in `directory` because the deletion of a revoked key's rows
//! needs it), [`receive`], [`send`], [`lookup`] (the grant held to write into a
//! device's mailbox), [`listing`] (the received grants for a provisioning) and
//! [`linked`] (the grants that arrive with it).
#![deny(clippy::wildcard_enum_match_arm)] // state table (spec 3.2.1): list every variant, no `_`

pub(crate) mod gate;
pub(in crate::profile) mod linked;
pub(crate) mod listing;
pub(in crate::profile) mod lookup;
pub(crate) mod receive;
pub(in crate::profile) mod send;

#[cfg(test)]
mod node_in_transaction_tests;
#[cfg(test)]
mod node_tests;
