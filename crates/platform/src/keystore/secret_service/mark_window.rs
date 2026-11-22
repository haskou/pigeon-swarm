// SPDX-License-Identifier: AGPL-3.0-only
//! The mark window of an operation (spec section 3.15.5, The bus; ADR 0008 section 3).
//!
//! `gnome-keyring` 42.1 reloads a replaced backing database under the same unique
//! bus name, so the owner pin of [`super::bus`] cannot tell that the calls of one
//! operation were answered from two databases. `read`, `remove` and `create` read
//! the exact mark search of the store tag of their name (`service =
//! pigeon-swarm-store`, `store = <tag>`) at both ends of the calls that decide what
//! they answer, on the pinned owner:
//!
//! - The opening read is the first call of `read` and `remove`, and the read right
//!   before `CreateItem` in `create`. A mark only in the locked list ends the
//!   operation there as `Temporary(StoreLocked)`; the name was prepared here when
//!   the unlocked list is not empty.
//! - The closing read runs after the last call, and only after an answer that
//!   returns or retires something ([`takes_the_closing_read`]): every other answer
//!   already retires nothing and writes nothing.
//! - [`verdict_of_the_window`] compares the two replies, each list sorted, so the
//!   order of the daemon does not count. A mark only in the locked list at either end
//!   is `Temporary(StoreLocked)`, checked first; any other difference is
//!   `Temporary(Unclassified)`, so no key loss, no final absence, no deletion and no
//!   value comes out of a switch the replies tell apart.
//!
//! What a mark compare cannot tell apart (a copy of the same store, a switch and a
//! switch back between the two reads, an object path reused by the new database) is
//! stated with its bound in ADR 0008 section 3.

use std::future::Future;

use zbus::OwnedObjectPath;

use super::bus::Bus;
use super::classify::BusFailure;
use super::locator::StoreTag;
use super::store_mark;
use crate::keystore::{FactorSourceError, TemporaryReason};

#[cfg(test)]
mod tests;

const UNCLASSIFIED: BusFailure =
    BusFailure::Answered(FactorSourceError::Temporary(TemporaryReason::Unclassified));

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

    /// Whether the mark is here: `true` when unlocked, `false` when in neither list.
    ///
    /// # Errors
    ///
    /// `Temporary(StoreLocked)` when the mark is only in the locked list.
    pub(super) fn presence(&self) -> Result<bool, BusFailure> {
        store_mark::presence_of_a_mark(self.unlocked.len(), self.locked.len())
    }
}

/// The verdict on the two mark reads of one operation.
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
    opening.presence()?;
    closing.presence()?;
    if opening == closing {
        Ok(())
    } else {
        Err(UNCLASSIFIED)
    }
}

/// Whether `answer` takes the closing mark read: a returned value or removal and a
/// key loss do, since they return or retire something; every other failure already
/// keeps the record and writes nothing.
pub(super) const fn takes_the_closing_read<Answer>(answer: &Result<Answer, BusFailure>) -> bool {
    matches!(
        answer,
        Ok(_) | Err(BusFailure::Answered(FactorSourceError::KeyLost(_)))
    )
}

/// Runs `body` inside the mark window of `tag` on `bus`: the opening read, `body`
/// with whether the name of `tag` was prepared in this store, then the closing read
/// and the verdict when [`takes_the_closing_read`] says so. A value of `body` that
/// fails the verdict is dropped here.
///
/// # Errors
///
/// The failure of either read, of [`MarkReply::presence`] at the opening, of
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
    let prepared_here = opening.presence()?;
    let answer = body(prepared_here).await;
    if !takes_the_closing_read(&answer) {
        return answer;
    }
    let closing = store_mark::search_the_mark_of(bus, tag).await?;
    verdict_of_the_window(&opening, &closing)?;
    answer
}
