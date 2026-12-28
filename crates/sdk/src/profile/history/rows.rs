// SPDX-License-Identifier: AGPL-3.0-only
//! The delivery of sent messages read by the id of their history row (ADR 0021 section 2.6.2,
//! "The id of a sent message"): one batched read of the profile, from the stored rows alone.

use pigeon_core::history::row_id::RowId;
use pigeon_store::history::{self, RowDelivery};

use crate::{error::SdkError, profile::Profile};

impl Profile {
    /// The copies of the send behind each of `ids`, with the state of each, in the order asked:
    /// the pointers of the rows and one walk of the outbox serve the whole call. The error of an
    /// id is its own, as for [`Profile::copy_states`].
    ///
    /// # Errors
    /// [`SdkError::Store`] for more than 100 ids (nothing is read then) and when the names of
    /// the outbox cannot be read.
    pub(crate) fn row_deliveries(
        &self,
        ids: &[RowId],
    ) -> Result<Vec<Result<RowDelivery, SdkError>>, SdkError> {
        Ok(history::states_of_rows(&self.database, ids)?
            .into_iter()
            .map(|answer| answer.map_err(SdkError::from))
            .collect())
    }
}
