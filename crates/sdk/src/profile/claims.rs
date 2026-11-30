// SPDX-License-Identifier: AGPL-3.0-only
//! The claims on one-time prekey ids, kept apart from the profile
//! chain: the `is_used` predicate of a prekey batch that records what it lets
//! through.

use std::cell::RefCell;

use pigeon_store::{database::Database, error::StoreError, prekey_ids::UsedPrekeyIds};

/// The `is_used` predicate of one batch, which also claims: an id it lets
/// through is recorded at once (ADR 0014 section 2.6 rule 4). `false` means
/// "this call recorded it" ([`UsedPrekeyIds::claim`] is atomic), so two live
/// processes cannot publish the same id. The first store failure is kept, every
/// later answer is `true`; [`PrekeyIdClaims::finish`] returns it.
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

    /// Ends the drawing. Errors: The store failure that made a claim fail, if
    /// one did.
    pub(crate) fn finish(self) -> Result<(), StoreError> {
        match self.state.into_inner().failure {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }
}
