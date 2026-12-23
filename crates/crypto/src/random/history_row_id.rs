// SPDX-License-Identifier: AGPL-3.0-only
//! The lasting id of one row of the local chat history (ADR 0013 row 46; ADR 0021
//! section 2.6.2, "The id of a sent message").
//!
//! A row is named by 16 random bytes, never derived from its text, its time or its
//! place, so two equal texts have two ids and an index that starts again at 0 after
//! a delete never names an old id. The id is public local data and no key: it is
//! stored in the row, joins the row to the copies of its send and is shown to the
//! front end; it never leaves the device, and it is never equal to the id of a
//! copy, which rides in the payload (`random/message_id.rs`). The draw is the
//! operating system's generator through the aborting path (ADR 0013 sections 3.6
//! and 3.8 rule 1), with no hedge, for the reasoning of row 35: a repeated id is
//! refused by the put-if-absent of its pointer record, a visible failure that
//! loses no message. Notes: ADR 0013 section 3.9, `random/history_row_id.rs`.

use super::fill;

/// The length of a history row id in bytes.
pub const HISTORY_ROW_ID_LEN: usize = 16;

/// Draws the 16 bytes of one history row id (ADR 0013 row 46). One draw per call:
/// never cached, never reused.
///
/// A generator failure aborts the process (ADR 0013 section 3.6), so the call
/// always returns fresh bytes.
#[must_use]
pub fn history_row_id_bytes() -> [u8; HISTORY_ROW_ID_LEN] {
    let mut bytes = [0_u8; HISTORY_ROW_ID_LEN];
    fill(&mut bytes);
    bytes
}

#[cfg(test)]
mod tests;
