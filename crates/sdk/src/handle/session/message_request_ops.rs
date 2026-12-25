// SPDX-License-Identifier: AGPL-3.0-only
//! The commands on the message requests and on the setting that refuses strangers: one read or one
//! transaction of the profile in the owner thread, with no await and no node, so none is cut short
//! half way and none sends anything. The delete of many asks for the close before each stored head
//! and rolls back whole.

use super::Session;
use crate::{
    MessageRequestTexts,
    error::{SdkError, StoreCause},
    handle::{
        DeletedMessageRequests, HandleError, MessageRequestCursor, MessageRequestName,
        MessageRequestPage, MessageRequestPageSize, command::Reply, wire::Slot,
    },
    identifiers::AccountId,
    port::{DirectoryConnector, LinkingConnector, NodeConnector},
};

use pigeon_store::{
    error::{MessageRequestError, StoreError},
    message_requests::DeleteAllError,
};

/// The error of the setting as the caller sees it: a damaged record has a name of its own.
fn setting_error(error: StoreError) -> HandleError {
    match error {
        StoreError::MessageRequest(MessageRequestError::StrangerSettingMalformed) => {
            HandleError::StrangerSettingDamaged
        }
        other => HandleError::Sdk(SdkError::from(other)),
    }
}

/// The error of a read of the texts of one request as the caller sees it: an account with no
/// request and a request that does not read back have a name of their own.
fn texts_error(error: SdkError) -> HandleError {
    match error {
        SdkError::Store(StoreCause(StoreError::MessageRequest(
            MessageRequestError::NotARequest,
        ))) => HandleError::NoMessageRequest,
        other => acceptance_error(other),
    }
}

/// The error of an operation that accepts an account (an accept, a send, an add) as the caller sees
/// it: a request that does not read back has a name of its own, because deleting the request is the
/// only way out. Every other error comes through unchanged.
pub(super) fn acceptance_error(error: SdkError) -> HandleError {
    match error {
        SdkError::Store(StoreCause(StoreError::MessageRequest(
            MessageRequestError::RequestMalformed,
        ))) => HandleError::MessageRequestDamaged,
        other => HandleError::Sdk(other),
    }
}

/// The error of the delete of many as the caller sees it: only the stop that the close asked for is
/// `Closed`. A failure of the store stays one, also while the handle closes.
fn delete_many_error(error: DeleteAllError) -> HandleError {
    match error {
        DeleteAllError::Stopped => HandleError::Closed,
        DeleteAllError::Store(error) => HandleError::Sdk(SdkError::from(error)),
    }
}

impl<C> Session<'_, '_, C>
where
    C: NodeConnector + DirectoryConnector + LinkingConnector + 'static,
{
    /// Reads the order of the open requests and gives the page of them that `cursor` and `size` name, or
    /// refuses a cursor that was made at another order of the list.
    pub(super) fn message_requests(
        &mut self,
        cursor: Slot<Option<MessageRequestCursor>>,
        size: Slot<MessageRequestPageSize>,
        reply: Reply<MessageRequestPage>,
    ) {
        let (cursor, size) = (cursor.into_inner(), size.into_inner());
        let start = cursor.map_or(0, MessageRequestCursor::position);
        let page = self
            .messenger
            .listed_message_requests(start, size.rows())
            .map_err(HandleError::Sdk)
            .and_then(|listing| {
                MessageRequestPage::of(listing, cursor, size, &mut self.message_requests)
            });
        reply.send(page);
    }

    /// Reads the texts of the request of `account`.
    pub(super) fn message_request_texts(
        &mut self,
        account: Slot<AccountId>,
        reply: Reply<MessageRequestTexts>,
    ) {
        let account = account.into_inner();
        reply.send(
            self.profile
                .message_request_texts(&account)
                .map_err(texts_error),
        );
    }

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

    /// Reads the setting that refuses strangers.
    pub(super) fn refuses_strangers(&mut self, reply: Reply<bool>) {
        reply.send(self.profile.refuses_strangers().map_err(setting_error));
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
