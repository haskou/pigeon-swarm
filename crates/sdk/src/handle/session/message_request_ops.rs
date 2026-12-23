// SPDX-License-Identifier: AGPL-3.0-only
//! The commands on the message requests and on the setting that refuses strangers: one read or one
//! transaction of the profile in the owner thread, with no await and no node, so none is cut short
//! half way and none sends anything.

use super::Session;
use crate::{
    error::SdkError,
    handle::{
        DeletedMessageRequests, HandleError, MessageRequestCursor, MessageRequestPage,
        MessageRequestPageSize, command::Reply, wire::Slot,
    },
    identifiers::AccountId,
    port::{DirectoryConnector, LinkingConnector, NodeConnector},
};

use pigeon_store::error::{MessageRequestError, StoreError};

/// The error of the setting as the caller sees it: a damaged record has a name of its own.
fn setting_error(error: StoreError) -> HandleError {
    match error {
        StoreError::MessageRequest(MessageRequestError::StrangerSettingMalformed) => {
            HandleError::StrangerSettingDamaged
        }
        other => HandleError::Sdk(SdkError::from(other)),
    }
}

impl<C> Session<'_, '_, C>
where
    C: NodeConnector + DirectoryConnector + LinkingConnector + 'static,
{
    /// Reads the open requests and gives the page of them that `cursor` and `size` name, or
    /// refuses a cursor that was made at another order of the list.
    pub(super) fn message_requests(
        &mut self,
        cursor: Slot<Option<MessageRequestCursor>>,
        size: Slot<MessageRequestPageSize>,
        reply: Reply<MessageRequestPage>,
    ) {
        let (cursor, size) = (cursor.into_inner(), size.into_inner());
        let page = self
            .messenger
            .listed_message_requests()
            .map_err(HandleError::Sdk)
            .and_then(|listing| {
                MessageRequestPage::of(listing, cursor, size, &mut self.message_requests)
            });
        reply.send(page);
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

    /// Deletes every request that can be deleted, in one transaction.
    pub(super) fn delete_all_message_requests(&mut self, reply: Reply<DeletedMessageRequests>) {
        reply.send(
            self.profile
                .delete_all_message_requests()
                .map(|deleted| {
                    DeletedMessageRequests::new(deleted.removed().len(), deleted.unreadable())
                })
                .map_err(HandleError::Sdk),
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
