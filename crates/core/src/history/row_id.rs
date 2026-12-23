// SPDX-License-Identifier: AGPL-3.0-only
//! The lasting id of one history row (ADR 0021 section 2.6.2, "The id of a sent message").
//!
//! 16 random bytes drawn once per message, never derived from its text, its time or its
//! place. It is the name a front end keeps for a message: it stays the same after a reopen,
//! two equal texts have two ids, and it is not the index of the row, which starts again at 0
//! when a conversation is deleted. It is local only: it is never sent, never written into a
//! payload, a request or a log line, and no conversion makes it the id of a copy
//! ([`crate::outbox::MessageId`], which rides in the payload) or the other way round.

use pigeon_crypto::random::history_row_id::{HISTORY_ROW_ID_LEN, history_row_id_bytes};

/// The id of one history row: public local data, no key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RowId([u8; HISTORY_ROW_ID_LEN]);

impl RowId {
    /// A new id of 16 bytes from the operating-system generator of `pigeon-crypto` (ADR 0013
    /// row 46). The callers are the send of the sdk, once per message, and the store of a
    /// received text, once per row.
    #[must_use]
    pub fn fresh() -> Self {
        Self(history_row_id_bytes())
    }

    /// The id made of `bytes`: the bytes of a stored row or of an id the front end handed back.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; HISTORY_ROW_ID_LEN]) -> Self {
        Self(bytes)
    }

    /// The bytes of the id.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; HISTORY_ROW_ID_LEN] {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::outbox::MessageId;

    #[test]
    fn a_fresh_row_id_is_drawn_each_time_and_is_never_all_zero() {
        let first = RowId::fresh();
        let second = RowId::fresh();
        assert_ne!(first, second);
        assert_ne!(first.as_bytes(), &[0; HISTORY_ROW_ID_LEN]);
    }

    #[test]
    fn a_row_id_is_its_16_bytes() {
        let id = RowId::from_bytes([7; HISTORY_ROW_ID_LEN]);
        assert_eq!(id.as_bytes(), &[7; 16]);
        assert_eq!(HISTORY_ROW_ID_LEN, 16);
    }

    /// The two ids are two types over the same width: the bytes of one never pass for the other
    /// without a caller writing the conversion, and no `From` exists.
    #[test]
    fn a_row_id_and_a_copy_id_of_the_same_bytes_are_two_values_of_two_types() {
        let row = RowId::from_bytes([9; HISTORY_ROW_ID_LEN]);
        let copy = MessageId::from_bytes([9; HISTORY_ROW_ID_LEN]);
        assert_eq!(row.as_bytes(), copy.as_bytes());
        assert_ne!(RowId::fresh().as_bytes(), MessageId::fresh().as_bytes());
    }
}
