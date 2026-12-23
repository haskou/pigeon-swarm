// SPDX-License-Identifier: AGPL-3.0-only
//! The size bound of the local chat history, as pure rules: the two validated bounds
//! ([`settings`]), the charge of a row and the verdict on a new one ([`charge`]) and the optional
//! retention of the newest rows of a conversation ([`retention`]) and the lasting id of a row
//! ([`row_id`]). The rows,
//! their counters and the transaction that applies the verdict live in `pigeon-store`; the
//! refusal a user sees lives in `pigeon-sdk` (ADR 0028 section 2.10).
//!
//! A bound counts charged bytes, never rows: a row is charged its stored value length plus
//! [`charge::ROW_OVERHEAD`], so the cost of checking every page when the profile opens stays
//! bounded whatever the shape of the rows.

pub mod charge;
pub mod retention;
pub mod row_id;
pub mod settings;

#[cfg(test)]
mod tests;
