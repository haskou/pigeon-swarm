// SPDX-License-Identifier: AGPL-3.0-only
//! The server of the reads: each is one run of store reads and signature checks over the messenger
//! and its profile, with no await, no node and no write. What it changes is the memory of the order
//! of three lists, which refuses the cursor of an older order, and the memory of the contact names
//! whose signatures were checked. Both go with the owner thread, so with the lock of the account.

use pigeon_crypto::seed::paper_check::check_paper_seed;

use super::LocalRead;
use crate::{
    NetworkId, SafetyNumber,
    error::SdkError,
    handle::{
        ContactListCursor, ContactListPage, ContactListPageSize, ContactNames, ContactRow,
        ConversationListCursor, ConversationListPageSize, ConversationPage, HandleError,
        HistoryCursor, HistoryPage, HistoryPageSize, LocalContactName, MessageRequestCursor,
        MessageRequestPage, MessageRequestPageSize, OwnDeviceChange, PaperSeedCheck, PreviewLength,
        TypedSeed, UsernameStatus,
        command::Reply,
        contact_list::Revisions,
        conversations::Order,
        history::read_error,
        message_requests::{setting_error, texts_error},
        trust_calls::own_account,
        unsent::{AccountsWithUnsent, UnsentTextList},
        wire::Wire,
    },
    identifiers::AccountId,
    mailbox_vault::MailboxVault as _,
    messenger::{CheckedNames, DeliveryState, HistoryRowId, MessageId, Messenger, RowDelivery},
    port::{DirectoryConnector, NodeConnector},
    profile::{Profile, username::UsernameConfig},
};

/// What the reads are answered from: the messenger and the profile of the session, lent.
pub(in crate::handle) struct Reader<'messenger, 'profile, C>
where
    C: NodeConnector + DirectoryConnector,
{
    messenger: &'messenger Messenger<'profile, C>,
    profile: &'messenger Profile,
    /// The username configuration of the username commands.
    usernames: &'messenger UsernameConfig,
    /// The number of the owner thread: the first half of the id of an own-device change.
    owner: u64,
    /// The order of the contact list this thread read last: what tells a cursor that still holds
    /// from one whose position would skip a contact.
    contact_list: Revisions,
    /// The names of the contacts whose signatures the reads of this thread checked, by the exact
    /// bytes they were checked for.
    checked_names: CheckedNames,
    /// The same for the list of message requests.
    message_requests: Revisions<Order>,
    /// The same for the list of conversations, whose order is the account bytes of the counters.
    conversations: Revisions<Order>,
}

/// Gives the answer of `read`, unless the caller stopped waiting: then `read` does not run.
fn answer<T: Wire>(reply: Reply<T>, read: impl FnOnce() -> Result<T, HandleError>) {
    if reply.caller_gone() {
        return;
    }
    reply.send(read());
}

impl<'messenger, 'profile, C> Reader<'messenger, 'profile, C>
where
    C: NodeConnector + DirectoryConnector,
{
    /// The reader of the owner thread `owner` over `messenger` and its `profile`.
    pub(in crate::handle) const fn new(
        messenger: &'messenger Messenger<'profile, C>,
        profile: &'messenger Profile,
        usernames: &'messenger UsernameConfig,
        owner: u64,
    ) -> Self {
        Self {
            messenger,
            profile,
            usernames,
            owner,
            contact_list: Revisions::new(owner),
            checked_names: CheckedNames::new(),
            message_requests: Revisions::new(owner),
            conversations: Revisions::new(owner),
        }
    }

    /// Runs one read and gives its answer.
    #[expect(
        clippy::too_many_lines,
        reason = "one arm per read and no wildcard, so a read added to the closed set is not served until it is listed here"
    )]
    pub(in crate::handle) fn serve(&mut self, read: LocalRead) {
        match read {
            LocalRead::TargetOfContact {
                account,
                roles,
                reply,
            } => answer(reply, || {
                let (account, roles) = (account.into_inner(), roles.into_inner());
                self.messenger
                    .target_of_contact(&account, &roles)
                    .map_err(HandleError::Sdk)
            }),
            LocalRead::OwnProfile { reply } => answer(reply, || {
                self.messenger.own_profile().map_err(HandleError::Sdk)
            }),
            LocalRead::StoredNode { reply } => answer(reply, || {
                self.messenger.stored_node().map_err(HandleError::Sdk)
            }),
            LocalRead::OwnDevices { reply } => answer(reply, || {
                self.profile.own_device_rows().map_err(HandleError::Sdk)
            }),
            LocalRead::OwnDeviceNotices { reply } => answer(reply, || self.own_device_notices()),
            LocalRead::ContactDeviceChanges { account, reply } => answer(reply, || {
                self.profile
                    .contact_device_changes(account.into_inner())
                    .map_err(HandleError::Sdk)
            }),
            LocalRead::ContactProfile { account, reply } => answer(reply, || {
                self.messenger
                    .contact_profile(&account.into_inner())
                    .map_err(HandleError::Sdk)
            }),
            LocalRead::ContactLocalName { account, reply } => {
                answer(reply, || self.contact_local_name(&account.into_inner()));
            }
            LocalRead::ContactRow { account, reply } => {
                answer(reply, || self.contact_row(&account.into_inner()));
            }
            LocalRead::ContactList {
                cursor,
                size,
                reply,
            } => answer(reply, || {
                self.contact_list(cursor.into_inner(), size.into_inner())
            }),
            LocalRead::ContactNames { reply } => answer(reply, || self.contact_names()),
            LocalRead::Conversations {
                cursor,
                size,
                preview,
                reply,
            } => answer(reply, || {
                self.conversations(cursor.into_inner(), size.into_inner(), preview.into_inner())
            }),
            LocalRead::MessageRequests {
                cursor,
                size,
                reply,
            } => answer(reply, || {
                self.message_requests(cursor.into_inner(), size.into_inner())
            }),
            LocalRead::MessageRequestTexts { account, reply } => answer(reply, || {
                self.profile
                    .message_request_texts(&account.into_inner())
                    .map_err(texts_error)
            }),
            LocalRead::RefusesStrangers { reply } => answer(reply, || {
                self.profile.refuses_strangers().map_err(setting_error)
            }),
            LocalRead::HeldAccountOfClaim { claim, reply } => answer(reply, || {
                self.profile
                    .held_account_of_claim_crypto(claim.into_inner().as_bytes())
                    .map(|account| account.map(AccountId::from_crypto))
                    .map_err(HandleError::Sdk)
            }),
            LocalRead::ContactTrust { peer, reply } => answer(reply, || {
                self.profile
                    .contact_trust(&peer.into_inner())
                    .map_err(HandleError::Sdk)
            }),
            LocalRead::ContactSafetyNumber { peer, reply } => {
                answer(reply, || self.safety_number(&peer.into_inner()));
            }
            LocalRead::CheckPaperSeed { typed, reply } => {
                answer(reply, || Ok(self.check_paper_seed(typed.into_inner())));
            }
            LocalRead::HistoryPage {
                account,
                cursor,
                size,
                reply,
            } => answer(reply, || {
                let (cursor, size) = (cursor.into_inner(), size.into_inner());
                self.history_page(&account.into_inner(), cursor, size)
            }),
            LocalRead::HistoryUsage { account, reply } => answer(reply, || {
                self.profile
                    .history_usage(account.into_inner().as_crypto())
                    .map_err(read_error)
            }),
            LocalRead::HistoryRetention { reply } => answer(reply, || {
                self.profile.read_history_retention().map_err(read_error)
            }),
            LocalRead::OutboxState { id, reply } => answer(reply, || {
                self.messenger
                    .outbox_state(&id.into_inner())
                    .map_err(HandleError::Sdk)
            }),
            LocalRead::OutboxStates { ids, reply } => {
                answer(reply, || self.outbox_states(&ids.into_inner()));
            }
            LocalRead::DeliveryOfRows { ids, reply } => {
                answer(reply, || self.delivery_of_rows(&ids.into_inner()));
            }
            LocalRead::UnsentTexts { account, reply } => answer(reply, || {
                self.profile
                    .unsent_texts(account.into_inner().as_crypto())
                    .map(UnsentTextList::of)
                    .map_err(HandleError::Sdk)
            }),
            LocalRead::AccountsWithUnsent { reply } => answer(reply, || {
                self.profile
                    .accounts_with_unsent()
                    .map(AccountsWithUnsent::of)
                    .map_err(HandleError::Sdk)
            }),
            LocalRead::UsernameStatus { network, reply } => {
                answer(reply, || self.username_status(&network.into_inner()));
            }
        }
    }

    /// The pending notices of the own device list, grouped by change. A record that does not
    /// decode is an error, never an empty list.
    fn own_device_notices(&self) -> Result<Vec<OwnDeviceChange>, HandleError> {
        self.profile
            .pending_own_device_notices()
            .map(|notices| OwnDeviceChange::group(self.owner, notices))
            .map_err(HandleError::Sdk)
    }

    /// The local name of the contact `account`.
    fn contact_local_name(
        &self,
        account: &AccountId,
    ) -> Result<Option<LocalContactName>, HandleError> {
        self.profile
            .contact_local_name(account.as_crypto())
            .map(|name| name.map(LocalContactName::of_store))
            .map_err(HandleError::Sdk)
    }

    /// The row of the contact `account`, or `None` for an account that is no contact.
    pub(in crate::handle) fn contact_row(
        &self,
        account: &AccountId,
    ) -> Result<Option<ContactRow>, HandleError> {
        self.messenger
            .listed_contact(account.as_crypto(), &self.checked_names)
            .map(|listed| listed.map(ContactRow::of))
            .map_err(HandleError::Sdk)
    }

    /// The page that `cursor` and `size` name of the contacts the user accepted, or the refusal of
    /// a cursor that was made at another order of the list.
    pub(in crate::handle) fn contact_list(
        &mut self,
        cursor: Option<ContactListCursor>,
        size: ContactListPageSize,
    ) -> Result<ContactListPage, HandleError> {
        let listing = self
            .messenger
            .listed_contacts(&mut self.checked_names)
            .map_err(HandleError::Sdk)?;
        ContactListPage::of(listing, cursor, size, &mut self.contact_list)
    }

    /// Every contact the user accepted, with its names.
    pub(in crate::handle) fn contact_names(&mut self) -> Result<ContactNames, HandleError> {
        self.messenger
            .listed_contacts(&mut self.checked_names)
            .map(ContactNames::of)
            .map_err(HandleError::Sdk)
    }

    /// The page that `cursor` and `size` name of the list of conversations, with the previews cut
    /// to `preview`, or the refusal of a cursor that was made at another order of the list.
    fn conversations(
        &mut self,
        cursor: Option<ConversationListCursor>,
        size: ConversationListPageSize,
        preview: PreviewLength,
    ) -> Result<ConversationPage, HandleError> {
        let start = cursor.map_or(0, ConversationListCursor::position);
        let list = self
            .profile
            .conversation_list(start, size.rows())
            .map_err(read_error)?;
        ConversationPage::of(list, (cursor, size, preview), &mut self.conversations)
    }

    /// The page that `cursor` and `size` name of the open requests, or the refusal of a cursor that
    /// was made at another order of the list.
    fn message_requests(
        &mut self,
        cursor: Option<MessageRequestCursor>,
        size: MessageRequestPageSize,
    ) -> Result<MessageRequestPage, HandleError> {
        let start = cursor.map_or(0, MessageRequestCursor::position);
        let listing = self
            .messenger
            .listed_message_requests(start, size.rows())
            .map_err(HandleError::Sdk)?;
        MessageRequestPage::of(listing, cursor, size, &mut self.message_requests)
    }

    /// The safety number with `peer`: the account of this device is unsealed for this one run and
    /// never leaves the thread.
    fn safety_number(&self, peer: &AccountId) -> Result<SafetyNumber, HandleError> {
        own_account(self.profile)
            .and_then(|own| self.profile.contact_safety_number(&own, peer))
            .map_err(HandleError::Trust)
    }

    /// The paper-copy check of the seed (ADR 0001 section 2.5.2): the typed text goes by value to
    /// `pigeon_crypto`, with the account this profile was bound to at open. The seed of the profile
    /// is not unsealed.
    fn check_paper_seed(&self, typed: TypedSeed) -> PaperSeedCheck {
        let account = self.profile.account_id();
        PaperSeedCheck::of(check_paper_seed(typed.into_text(), account))
    }

    /// One page of the conversation with `account`.
    fn history_page(
        &self,
        account: &AccountId,
        cursor: Option<HistoryCursor>,
        size: HistoryPageSize,
    ) -> Result<HistoryPage, HandleError> {
        self.profile
            .history_page(
                account.as_crypto(),
                cursor.map(HistoryCursor::to_store),
                size.rows(),
            )
            .map(HistoryPage::of)
            .map_err(read_error)
    }

    /// Where each copy of `ids` is in its life, in one batch: the messages of a history page.
    fn outbox_states(
        &self,
        ids: &[MessageId],
    ) -> Result<Vec<Result<Option<DeliveryState>, HandleError>>, HandleError> {
        let states = self
            .messenger
            .outbox_states(ids)
            .map_err(HandleError::Sdk)?;
        Ok(states
            .into_iter()
            .map(|state| state.map_err(HandleError::Sdk))
            .collect())
    }

    /// Where the copies of the messages `ids` name are, in one batch: the messages of a history
    /// page, by the id of their row.
    fn delivery_of_rows(
        &self,
        ids: &[HistoryRowId],
    ) -> Result<Vec<Result<RowDelivery, HandleError>>, HandleError> {
        let rows = self
            .messenger
            .delivery_of_rows(ids)
            .map_err(HandleError::Sdk)?;
        Ok(rows
            .into_iter()
            .map(|row| row.map_err(HandleError::Sdk))
            .collect())
    }

    /// The view of the username of this device in `network`, with the rename time that
    /// [`Profile::publish_username`] enforces ([`Profile::rename_available_at`]) and the time
    /// from which the name is renewed ([`Profile::renewal_due_at`]). A removed device is told so: a
    /// step that its removal stopped would read as one that still goes on.
    pub(in crate::handle) fn username_status(
        &self,
        network: &NetworkId,
    ) -> Result<Option<UsernameStatus>, HandleError> {
        let _ = self.profile.refuse_when_removed()?;
        let Some(own) = self
            .profile
            .own_username(network.as_proto())
            .map_err(SdkError::from)?
        else {
            return Ok(None);
        };
        let rename_at = self.profile.rename_available_at(&own, self.usernames)?;
        let renewal_at = self.profile.renewal_due_at(&own, self.usernames)?;
        Ok(UsernameStatus::of(
            &own,
            self.profile.account_id(),
            rename_at,
            renewal_at,
        ))
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::answer;
    use crate::handle::command::Reply;

    #[tokio::test]
    async fn a_read_runs_for_a_caller_that_waits_and_not_for_one_that_left() {
        let runs = Cell::new(0);
        let read = || {
            runs.set(runs.get() + 1);
            Ok(true)
        };
        let (reply, caller) = Reply::channel();
        drop(caller);

        answer(reply, read);
        assert_eq!(runs.get(), 0, "the caller left");

        let (reply, caller) = Reply::channel();
        answer(reply, read);
        assert_eq!(runs.get(), 1);
        assert!(caller.await.unwrap().into_inner().unwrap());
    }
}
