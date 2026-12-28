// SPDX-License-Identifier: AGPL-3.0-only
//! The mark window of an operation (spec section 3.15.5, The bus; ADR 0008
//! section 3): `gnome-keyring` 42.1 reloads a replaced database under the same
//! unique bus name, so `read`, `remove` and `create` read the exact mark search
//! of their name's store tag at both ends of the calls that decide their
//! answer.
//!
//! The opening read is the first call of `read` and `remove`, and the one right
//! before `CreateItem`; the closing read runs only after an answer that returns
//! or retires something ([`takes_the_closing_read`]). [`verdict_of_the_window`]
//! compares the two sorted replies: a locked-only mark at either end is
//! `Temporary(StoreLocked)`, checked first; any other difference is
//! `Temporary(Unclassified)`, so no key loss, final absence, deletion or value
//! comes out of a switch. What a mark compare cannot tell apart is stated with
//! its bound in ADR 0008 section 3. Notes: ADR 0008 section 2.10.2,
//! `secret_service/mark_window.rs`.

use std::future::Future;

use pigeon_secret_bus::Bus;
use zbus::OwnedObjectPath;

use super::classify::BusFailure;
use super::locator::StoreTag;
use super::store_mark;
use crate::keystore::FactorSourceError;
use crate::keystore::t1_verdicts::{self, MarkRead, WindowFailure, presence_of_a_mark};

#[cfg(test)]
mod tests;

/// The reply of the exact mark search of one store tag, in its canonical form: the
/// unlocked and the locked object paths, each list sorted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct MarkReply {
    unlocked: Vec<OwnedObjectPath>,
    locked: Vec<OwnedObjectPath>,
}

impl MarkReply {
    /// The canonical form of the `(unlocked, locked)` reply of `SearchItems`.
    pub(super) fn new(
        mut unlocked: Vec<OwnedObjectPath>,
        mut locked: Vec<OwnedObjectPath>,
    ) -> Self {
        // An object path has one text form, so the order of the texts is canonical.
        unlocked.sort_unstable_by(|left, right| left.as_str().cmp(right.as_str()));
        locked.sort_unstable_by(|left, right| left.as_str().cmp(right.as_str()));
        Self { unlocked, locked }
    }
}

impl MarkRead for MarkReply {
    /// Whether the mark is here: `true` when unlocked, `false` when in neither list;
    /// `Temporary(StoreLocked)` when it is only in the locked list.
    fn presence(&self) -> Result<bool, FactorSourceError> {
        presence_of_a_mark(self.unlocked.len(), self.locked.len())
    }
}

impl WindowFailure for BusFailure {
    fn is_key_loss(&self) -> bool {
        matches!(self, Self::Answered(FactorSourceError::KeyLost(_)))
    }
}

/// The verdict on the two mark reads of one operation
/// ([`t1_verdicts::verdict_of_the_window`]), as a bus failure.
///
/// # Errors
///
/// `Temporary(StoreLocked)` when either reply holds the mark only in the locked
/// list, checked before the compare; `Temporary(Unclassified)` when the replies
/// differ in any path of either list.
pub(super) fn verdict_of_the_window(
    opening: &MarkReply,
    closing: &MarkReply,
) -> Result<(), BusFailure> {
    t1_verdicts::verdict_of_the_window(opening, closing).map_err(BusFailure::Answered)
}

/// Whether `answer` takes the closing mark read
/// ([`t1_verdicts::takes_the_closing_read`]).
pub(super) fn takes_the_closing_read<Answer>(answer: &Result<Answer, BusFailure>) -> bool {
    t1_verdicts::takes_the_closing_read(answer)
}

/// Runs `body` inside the mark window of `tag` on `bus`: the opening read, `body`
/// with whether the name of `tag` was prepared in this store, then the closing read
/// and the verdict when [`takes_the_closing_read`] says so. A value of `body` that
/// fails the verdict is dropped here.
///
/// # Errors
///
/// The failure of either read, of the presence of the mark at the opening, of
/// `body`, or of [`verdict_of_the_window`].
pub(super) async fn within_the_mark_window<Answer, Body, Pending>(
    bus: &Bus,
    tag: &StoreTag,
    body: Body,
) -> Result<Answer, BusFailure>
where
    Body: FnOnce(bool) -> Pending,
    Pending: Future<Output = Result<Answer, BusFailure>>,
{
    let opening = store_mark::search_the_mark_of(bus, tag).await?;
    let prepared_here = opening.presence().map_err(BusFailure::Answered)?;
    let answer = body(prepared_here).await;
    if !takes_the_closing_read(&answer) {
        return answer;
    }
    let closing = store_mark::search_the_mark_of(bus, tag).await?;
    verdict_of_the_window(&opening, &closing)?;
    answer
}
