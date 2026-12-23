// SPDX-License-Identifier: AGPL-3.0-only
//! The identity of one queued copy of the durable outbox (ADR 0013 row 35; ADR
//! 0021 section 2.6.2).
//!
//! A queued copy is named by 16 random bytes, never derived from the content,
//! so two equal messages to one device have two ids. The id is public data
//! and no key: it names a row of the profile, shows in a delivery report and
//! rides inside the session encryption as the message id entry of the payload,
//! where the delivery acknowledgement names it back; no node and no observer of
//! the wire sees it. The draw is the operating system's generator
//! through the aborting path (ADR 0013 sections 3.6 and 3.8 rule 1), with no
//! hedge: a repeated id is refused by the store (a put-if-absent over the
//! names), which is a visible failure that loses nothing queued, and a hedge
//! would add a root-key read to every send for nothing (the reasoning of row
//! 31). Notes: ADR 0013 section 3.9, `random/message_id.rs`.

use super::fill;

/// The length of a message id in bytes.
pub const MESSAGE_ID_LEN: usize = 16;

/// Draws the 16 bytes of one message id (ADR 0013 row 35). One draw per call:
/// never cached, never reused.
///
/// A generator failure aborts the process (ADR 0013 section 3.6), so the call
/// always returns fresh bytes.
#[must_use]
pub fn message_id_bytes() -> [u8; MESSAGE_ID_LEN] {
    let mut bytes = [0_u8; MESSAGE_ID_LEN];
    fill(&mut bytes);
    bytes
}

#[cfg(test)]
mod tests;
