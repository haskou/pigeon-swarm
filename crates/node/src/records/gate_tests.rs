// SPDX-License-Identifier: AGPL-3.0-only
//! The record stores and the node's one verification gate (spec 4.5, card
//! PS-397; holder cases 7 to 39 of SL-HOLD-PS397).
//!
//! A gate is **full** when every permit is held and the queue has no free
//! place: a request that needs a signature check is then dropped
//! ([`RecordStoreError::VerificationsBusy`]) with nothing stored, no floor moved
//! and no signature checked, while a request that needs no signature check, and
//! every fetch, gets its normal answer. The tests fill a gate with real
//! verifications held on other threads, wait on the gate's own counts (never on
//! a duration), and read the signature counts of `work_count`, so a refusal
//! that quietly spent a signature fails too.
//!
//! - [`busy`]: what takes a permit, and is dropped when the gate is full.
//! - [`free`]: what takes none, and is answered when the gate is full.
//! - [`lifetime`]: how long a request keeps its one permit.
//! - [`cold`]: a request with no keys in memory still holds one permit.

mod busy;
mod cold;
mod free;
mod lifetime;
pub(crate) mod support;
