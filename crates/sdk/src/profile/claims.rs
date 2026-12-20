// SPDX-License-Identifier: AGPL-3.0-only
//! The claims on one-time prekey ids, kept apart from the profile
//! chain: the `is_used` predicate of a prekey batch that records what it lets
//! through, every claim of one batch in one store transaction.

use std::cell::RefCell;

use pigeon_core::error::CoreError;
use pigeon_store::{
    database::{Database, Transaction},
    error::StoreError,
    prekey_ids::UsedPrekeyIds,
};

use crate::error::SdkError;

/// The claims of one batch over `database`, knowing the ids used when they
/// were made; [`PrekeyIdClaims::claimed`] runs the draw with them.
pub(crate) struct PrekeyIdClaims<'a> {
    database: &'a Database,
    used: UsedPrekeyIds,
}

impl<'a> PrekeyIdClaims<'a> {
    /// Claims over `database`, knowing the ids `used` at this moment.
    pub(crate) fn new(database: &'a Database, used: UsedPrekeyIds) -> Self {
        Self { database, used }
    }

    /// Runs `draw`, which draws the ids of one batch, with the `is_used`
    /// predicate that also claims: an id it lets through is recorded at once
    /// (ADR 0014 section 2.6 rule 4). `false` means "this call recorded it"
    /// ([`UsedPrekeyIds::claim`] is atomic), so two live processes cannot
    /// publish the same id; an id that another handle recorded since the set
    /// was loaded answers `true`, and the draw takes another (the draw bounds
    /// its own attempts per key).
    ///
    /// Every claim runs in one store transaction that commits after `draw`
    /// returned `Ok`, so a batch costs one durable commit, not one per id, and
    /// a draw that fails records none of its ids. The first store failure is
    /// kept, every later answer is `true`, and it is returned instead of the
    /// draw's result, with nothing recorded.
    ///
    /// Errors: the store failure of a claim; the error of `draw`;
    /// [`StoreError::BackendFault`] when the transaction does not open or
    /// commit.
    pub(crate) fn claimed<T>(
        self,
        draw: impl FnOnce(&dyn Fn(u32) -> bool) -> Result<T, CoreError>,
    ) -> Result<T, SdkError> {
        let Self { database, used } = self;
        database.transaction(|transaction| {
            let claims = TransactionClaims {
                transaction,
                state: RefCell::new(ClaimState {
                    used,
                    failure: None,
                }),
            };
            let drawn = draw(&|id| claims.is_used(id));
            if let Some(error) = claims.state.into_inner().failure {
                return Err(SdkError::from(error));
            }
            drawn.map_err(SdkError::from)
        })
    }
}

/// The claims of one batch inside its transaction.
struct TransactionClaims<'t, 'd> {
    transaction: &'t Transaction<'d>,
    state: RefCell<ClaimState>,
}

/// The ids known to be used, and the first store failure of a claim.
struct ClaimState {
    used: UsedPrekeyIds,
    failure: Option<StoreError>,
}

impl TransactionClaims<'_, '_> {
    /// Whether `id` is taken; when it is not, takes it for the caller.
    fn is_used(&self, id: u32) -> bool {
        let mut state = self.state.borrow_mut();
        if state.failure.is_some() || state.used.contains(id) {
            return true;
        }
        match state.used.claim(self.transaction, id) {
            Ok(claimed_now) => !claimed_now,
            Err(error) => {
                state.failure = Some(error);
                true
            }
        }
    }
}
