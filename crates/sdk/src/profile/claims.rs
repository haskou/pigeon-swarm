// SPDX-License-Identifier: AGPL-3.0-only
//! The claims on one-time prekey ids (PS-417), kept apart from the profile
//! chain: the `is_used` predicate of a prekey batch that records what it lets
//! through.

use std::cell::RefCell;

use pigeon_store::{database::Database, error::StoreError, prekey_ids::UsedPrekeyIds};

/// The `is_used` predicate of one batch, which also claims: an id it lets
/// through is recorded in the profile at once (ADR 0014 section 2.6 rule 4).
///
/// The batch generator asks `is_used(id)` for every id it draws and draws
/// again when the answer is `true`. Here the answer `false` means "this call
/// recorded the id", through the atomic insert of
/// [`UsedPrekeyIds::claim`]; `true` means it was already taken, by this batch,
/// by an earlier one, or by another process that has the profile open. So two
/// live processes cannot publish the same id, and the batch stays the one the
/// generator made: every id in it has its own key pair, drawn once, signed
/// once. (Drawing first and recording afterwards would have to replace a key
/// whose id lost, after its pair and the signature exist.)
///
/// The predicate cannot return an error, so the first store failure is kept
/// and every later answer is `true`; [`PrekeyIdClaims::finish`] returns it and
/// must be called after the batch is built. An id claimed for a batch that is
/// then never sent costs one of 2^24 values, as the module documentation of
/// `UsedPrekeyIds` explains.
pub(crate) struct PrekeyIdClaims<'a> {
    database: &'a Database,
    state: RefCell<ClaimState>,
}

struct ClaimState {
    used: UsedPrekeyIds,
    failure: Option<StoreError>,
}

impl<'a> PrekeyIdClaims<'a> {
    /// Claims over `database`, knowing the ids `used` at this moment.
    pub(crate) fn new(database: &'a Database, used: UsedPrekeyIds) -> Self {
        Self {
            database,
            state: RefCell::new(ClaimState {
                used,
                failure: None,
            }),
        }
    }

    /// Whether `id` is taken; when it is not, takes it for the caller.
    pub(crate) fn is_used(&self, id: u32) -> bool {
        let mut state = self.state.borrow_mut();
        if state.failure.is_some() || state.used.contains(id) {
            return true;
        }
        match state.used.claim(self.database, id) {
            Ok(claimed_now) => !claimed_now,
            Err(error) => {
                state.failure = Some(error);
                true
            }
        }
    }

    /// Ends the drawing.
    ///
    /// # Errors
    /// The store failure that made a claim fail, if one did.
    pub(crate) fn finish(self) -> Result<(), StoreError> {
        match self.state.into_inner().failure {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }
}
