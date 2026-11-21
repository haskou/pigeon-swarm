// SPDX-License-Identifier: AGPL-3.0-only
//! The write grants of the profile (ADR 0021 section 2.5; spec sections 3.8.11
//! and 4.5.5; rows G1 to G11 and W10 of section 3.2.1).
//!
//! [`gate`] is the one place that decides whether a grant is kept, held or
//! dropped, on every path: a grant received on a session, a grant a sibling
//! device sent, the confirmation of a held grant (`device_send/grant_confirm.rs`)
//! and a grant this device offers. The other modules carry what the gate
//! decides on:
//!
//! - `directory/address.rs`: the one construction of the sender address a grant
//!   is stored under (it lives in `directory`, the lowest domain, because the
//!   deletion of the rows of a revoked key needs it);
//! - [`receive`]: what a message that carried a grant hands out, and the seam of
//!   the confirmation of a held grant;
//! - [`send`]: the grants that leave with a message;
//! - [`lookup`]: the grant held to write into the mailbox of a device;
//! - [`listing`]: the received grants, listed for the provisioning of a new
//!   device;
//! - [`linked`]: the grants that arrive at a new device with the provisioning.
#![deny(clippy::wildcard_enum_match_arm)] // state table (spec 3.2.1): list every variant, no `_`

pub(crate) mod gate;
pub(in crate::profile) mod linked;
pub(in crate::profile) mod listing;
pub(in crate::profile) mod lookup;
pub(crate) mod receive;
pub(in crate::profile) mod send;
