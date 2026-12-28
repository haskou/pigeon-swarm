// SPDX-License-Identifier: AGPL-3.0-only
//! The commands that delete message requests and the one that sets the refusal of strangers: one
//! transaction of the profile in the owner thread, with no await and no node, so none is cut short
//! half way and none sends anything. The delete of many asks for the close before each stored head
//! and rolls back whole.

use super::Session;
use crate::{
    error::DeleteRequestError,
    handle::{
        DeletedMessageRequests, HandleError, MessageRequestName, command::Reply,
        message_requests::setting_error, wire::Slot,
    },
    identifiers::AccountId,
    port::{DirectoryConnector, LinkingConnector, NodeConnector},
};

use pigeon_store::message_requests::DeleteAllError;

/// The error of the delete of many as the caller sees it: only the stop that the close asked for is
/// `Closed`, and a refusal has the name that the delete of one gives it. Any other failure of the
/// store stays one, also while the handle closes.
fn delete_many_error(error: DeleteAllError) -> HandleError {
    match error {
        DeleteAllError::Stopped => HandleError::Closed,
        DeleteAllError::Store(error) => match DeleteRequestError::from_store(error) {
            DeleteRequestError::Sdk(error) => HandleError::Sdk(error),
            refused => HandleError::DeleteRequest(refused),
        },
    }
}

impl<C> Session<'_, '_, C>
where
    C: NodeConnector + DirectoryConnector + LinkingConnector + 'static,
{
    /// Deletes the request of `account`, in one transaction.
    pub(super) fn delete_message_request(&mut self, account: Slot<AccountId>, reply: Reply<()>) {
        let account = account.into_inner();
        reply.send(
            self.profile
                .delete_message_request(account.as_crypto())
                .map_err(HandleError::from),
        );
    }

    /// Deletes the named `requests` that are still there, in one transaction, or none when the
    /// handle closes before the last stored head is reached.
    pub(super) fn delete_message_requests(
        &mut self,
        requests: Slot<Vec<MessageRequestName>>,
        reply: Reply<DeletedMessageRequests>,
    ) {
        let named = requests
            .into_inner()
            .iter()
            .map(MessageRequestName::stored)
            .collect();
        reply.send(
            self.profile
                .delete_message_requests(&named, &self.interrupts.shutdown)
                .map(|deleted| DeletedMessageRequests::of(&deleted))
                .map_err(delete_many_error),
        );
    }

    /// Turns the setting that refuses strangers on or off.
    pub(super) fn set_refuse_strangers(&mut self, refuse: Slot<bool>, reply: Reply<()>) {
        reply.send(
            self.profile
                .set_refuses_strangers(refuse.into_inner())
                .map_err(setting_error),
        );
    }
}

#[cfg(test)]
mod tests {
    use pigeon_store::error::{HistoryError, StoreError};

    use super::*;
    use crate::error::SdkError;

    #[test]
    fn a_store_error_that_is_no_malformed_counter_stays_the_error_of_the_database() {
        for error in [
            StoreError::ReservedRecordName,
            StoreError::from(HistoryError::HistoryDamaged),
        ] {
            let expected = SdkError::from(error);
            assert_eq!(
                DeleteRequestError::from_store(error),
                DeleteRequestError::Sdk(expected.clone())
            );
            let many = delete_many_error(DeleteAllError::Store(error));
            assert!(
                matches!(&many, HandleError::Sdk(found) if *found == expected),
                "{many:?}"
            );
        }
    }
}
