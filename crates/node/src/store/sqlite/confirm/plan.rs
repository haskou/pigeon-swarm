// SPDX-License-Identifier: AGPL-3.0-only
//! The arithmetic of one confirm (module documentation of the parent): whether
//! it would change anything, read before any transaction so a replay opens
//! none, and the eviction count the transaction uses.
//!
//! **A replay costs primary-key reads, in every shape.** The plan reads the row
//! of the floor and the eviction watermark and, per named digest, the blob and
//! the set entry: `2n + 1` primary-key reads, `n <= 64`, and nothing else. It
//! never reads the entries of the mailbox. That needs no arithmetic: a digest
//! is a new entry only when its confirm is kept, is newer than the eviction
//! watermark and is not in the set, and a new entry is always a change (it
//! stays, or the eviction that drops it raises the watermark). A replay of a
//! confirm whose entries were evicted is at or below the watermark, and one
//! whose entries were pruned is no longer kept, so neither names a new entry.

use pigeon_proto::mailbox_id::MailboxId;
use rusqlite::{Connection, OptionalExtension as _, params};

use super::{enters_set, is_confirmed_in, marks_in};
use crate::{
    mailbox_v1::replay::{CONFIRMED_ENTRY_BYTES, VerifiedConfirm},
    store::{Corruption, StoreError},
};

/// What a confirm would change, read before any transaction with the store
/// mutex held, by the same rules as [`super::write_confirm`].
pub(super) struct Plan {
    raises_floor: bool,
    /// Whether this mailbox holds a blob that the confirm names.
    holds_named_blob: bool,
    /// Whether a named digest would enter the set.
    has_new_entry: bool,
}

impl Plan {
    /// Reads the plan of `confirm`: `2n + 1` primary-key reads at most.
    pub(super) fn read(
        conn: &Connection,
        confirm: &VerifiedConfirm<'_>,
    ) -> Result<Self, StoreError> {
        let mailbox_id = confirm.mailbox_id();
        let marks = marks_in(conn, mailbox_id)?;
        let enters = enters_set(confirm, marks.evicted_up_to_ms);
        let mut plan = Self {
            raises_floor: confirm.floor_ms() > marks.floor_ms,
            holds_named_blob: false,
            has_new_entry: false,
        };
        for digest in confirm.digests().as_slice() {
            plan.holds_named_blob |= blob_len(conn, mailbox_id, digest.as_bytes())?.is_some();
            plan.has_new_entry |=
                enters && !is_confirmed_in(conn, mailbox_id, digest.as_bytes(), confirm.horizon())?;
        }
        Ok(plan)
    }

    /// No higher floor, no held blob and no new entry: a replay, also of a
    /// confirm whose entries were pruned or evicted. Pruning the expired
    /// entries, or evicting old ones, alone waits for the next confirm that
    /// changes something.
    pub(super) const fn changes_nothing(&self) -> bool {
        !self.raises_floor && !self.holds_named_blob && !self.has_new_entry
    }
}

/// The stored length of the blob `digest` of `mailbox_id`, if it is held.
pub(super) fn blob_len(
    conn: &Connection,
    mailbox_id: &MailboxId,
    digest: &[u8; 32],
) -> Result<Option<u64>, StoreError> {
    let len: Option<i64> = conn
        .query_row(
            "SELECT len FROM blobs WHERE mailbox_id = ?1 AND digest = ?2",
            params![mailbox_id.as_bytes().as_slice(), digest.as_slice()],
            |row| row.get(0),
        )
        .optional()?;
    len.map(|len| {
        Corruption::NegativeBlobSize
            .unsigned(len)
            .map_err(StoreError::from)
    })
    .transpose()
}

/// The room of one mailbox: its byte cap and the most entries its set holds.
#[derive(Clone, Copy)]
pub(super) struct Room {
    pub(super) byte_cap: u64,
    pub(super) max_entries: u64,
}

/// How many of the oldest `entries` must go so that the set holds at most
/// `room.max_entries` and the mailbox, at `mailbox_bytes` with them, fits its
/// byte cap: the larger of the two shortfalls, at most every entry (a mailbox
/// over its cap with blobs alone keeps no entry).
pub(super) const fn entries_to_evict(entries: u64, mailbox_bytes: u64, room: Room) -> u64 {
    let over_count = entries.saturating_sub(room.max_entries);
    let over_bytes = mailbox_bytes
        .saturating_sub(room.byte_cap)
        .div_ceil(CONFIRMED_ENTRY_BYTES);
    let evict = if over_count > over_bytes {
        over_count
    } else {
        over_bytes
    };
    if evict > entries { entries } else { evict }
}

/// What one committed confirm changed, for the counters.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(super) struct Change {
    /// Bytes of the deleted blobs.
    pub(super) released_blob_bytes: u64,
    /// Entries inserted.
    pub(super) added_entries: u64,
    /// Entries pruned or evicted.
    pub(super) removed_entries: u64,
}

impl Change {
    /// The mailbox's byte count after this change, from `before`.
    pub(super) const fn applied_to(&self, before: u64) -> u64 {
        before
            .saturating_add(self.added_entries.saturating_mul(CONFIRMED_ENTRY_BYTES))
            .saturating_sub(self.released_blob_bytes)
            .saturating_sub(self.removed_entries.saturating_mul(CONFIRMED_ENTRY_BYTES))
    }
}
