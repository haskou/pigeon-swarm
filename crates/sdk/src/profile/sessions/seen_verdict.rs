// SPDX-License-Identifier: AGPL-3.0-only
//! The verdict on the id and the sender time of a text, in the transaction of its ratchet step (ADR
//! 0021 section 2.6.2, "Seen message ids (receiver)"). The rules are
//! `pigeon_core::seen_messages::watermark`; the records are `pigeon_store::seen_messages`; this
//! module fixes the order and the clock, once, for every path that opens a text of a contact.
//!
//! 1. A sender time above `now` plus the ahead limit is refused before anything is read.
//! 2. The id is looked up in the set; a hit is a duplicate of a text shown before.
//! 3. A miss is compared with the watermark of the sender and the floor: at or below the larger of
//!    the two is refused, above it is new.
//!
//! The transaction that asks commits what the open wrote (the session step) whatever the verdict,
//! except for an error: a clock before 1970, or a record that does not read back, rolls it back
//! and the blob stays retryable. A refusal is never acknowledged.

use pigeon_core::{
    error::CoreError,
    outbox::MessageId,
    seen_messages::{
        SenderTimeRefusal,
        watermark::{check_above_threshold, check_not_ahead},
    },
};
use pigeon_crypto::account::AccountId;
use pigeon_store::{
    database::Transaction,
    error::StoreError,
    seen_messages::{Seen, lookup_in, marks_in},
};

use super::first_message::ReceiveError;
use crate::profile::{Profile, wall_clock::unix_millis};

/// What the set says of a text whose id and sender time were read.
pub(in crate::profile) enum SeenVerdict {
    /// The text is new: it is shown and its id is added.
    Unseen,
    /// The id is in the set, in this form: a copy of a text shown before.
    Shown(Seen),
    /// The sender time is refused: not shown, not a copy of anything the set holds.
    Refused(SenderTimeRefusal),
}

/// The id and the sender time a text carried, the account whose seen ids hold the id and the time
/// of the receiver's clock.
pub(in crate::profile) struct SeenText<'a> {
    /// The sender account of the bound record.
    pub(in crate::profile) account: &'a AccountId,
    /// The message id of the text.
    pub(in crate::profile) id: &'a MessageId,
    /// The sender time of the text, in unix milliseconds.
    pub(in crate::profile) sender_time_ms: u64,
    /// The wall clock of the profile, in unix milliseconds ([`Profile::verdict_clock_ms`]).
    pub(in crate::profile) now_ms: u64,
}

impl Profile {
    /// The clock of the verdict: the wall clock of the profile that stamps the history rows, in
    /// unix milliseconds.
    ///
    /// # Errors
    /// [`ReceiveError::Core`] for a clock before 1970: the blob is kept and nothing is written.
    pub(in crate::profile) fn verdict_clock_ms(&self) -> Result<u64, ReceiveError> {
        Ok(unix_millis(self.wall_clock.as_ref()).map_err(CoreError::from)?)
    }
}

/// The verdict on `text` in `transaction`.
///
/// # Errors
/// The store errors of a record that does not read back.
pub(in crate::profile) fn seen_verdict_in(
    transaction: &Transaction<'_>,
    text: &SeenText<'_>,
) -> Result<SeenVerdict, StoreError> {
    if let Err(refusal) = check_not_ahead(text.sender_time_ms, text.now_ms) {
        return Ok(SeenVerdict::Refused(refusal));
    }
    if let Some(seen) = lookup_in(transaction, text.account, text.id)? {
        return Ok(SeenVerdict::Shown(seen));
    }
    let marks = marks_in(transaction, text.account)?;
    Ok(
        match check_above_threshold(text.sender_time_ms, marks.account(), marks.floor()) {
            Ok(()) => SeenVerdict::Unseen,
            Err(refusal) => SeenVerdict::Refused(refusal),
        },
    )
}
