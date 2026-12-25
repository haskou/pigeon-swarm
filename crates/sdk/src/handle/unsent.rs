// SPDX-License-Identifier: AGPL-3.0-only
//! The unsent texts through the handle: a text the person sent is in the profile at once, also
//! while another call waits for a node (ADR 0021 section 2.6.2, "Unsent"; ADR 0028 section 2.9).
//!
//! A store and a deletion are no [`Command`]s: they do not wait behind the queue or behind the
//! command that runs. They have a channel of their own, of one place, and the owner thread answers
//! each with no await while it drives a command, between two commands, and after the last one: a
//! request that is in the channel when the handle ends is served before the profile closes. The
//! send of an unsent text is an ordinary command, and the two reads are reads of the profile like
//! the others (module `local_read`).

use std::future::Future;

use pigeon_store::outbox::{UnsentAccounts, UnsentOfAccount, UnsentText as StoredText};
use tokio::sync::mpsc;
use zeroize::Zeroizing;

use super::{
    Handle, HandleError, OutgoingText, ReceiverId,
    call::Call,
    command::{Command, Reply},
    local_read::LocalRead,
    wire::{Slot, commands},
};
use crate::{
    NetworkId,
    identifiers::AccountId,
    messaging_target::AsMessagingTarget,
    messenger::{HistoryRowId, SendReport},
    profile::Profile,
};

/// The requests the channel holds: one, for a front end stores one text at a time.
const WAITING_REQUESTS: usize = 1;

commands! {
    /// What [`Handle::store_unsent`] and [`Handle::delete_unsent`] ask of the owner thread. No
    /// `Debug`: a request may hold message plaintext.
    pub(super) enum UnsentRequest {
        Store {
            account: AccountId,
            network: NetworkId,
            text: OutgoingText,
            replaces: Option<HistoryRowId>,
        } -> UnsentText,
        Delete { row: HistoryRowId } -> (),
    }
}

/// The channel of the requests.
pub(super) fn requests() -> (mpsc::Sender<UnsentRequest>, mpsc::Receiver<UnsentRequest>) {
    mpsc::channel(WAITING_REQUESTS)
}

/// The owner side of the requests. A request is served whether or not its caller still waits: the
/// person sent the text, and only the answer is lost.
pub(super) struct UnsentServer<'profile> {
    requests: mpsc::Receiver<UnsentRequest>,
    profile: &'profile Profile,
}

impl<'profile> UnsentServer<'profile> {
    /// The owner side of `requests` over `profile`.
    pub(super) const fn new(
        requests: mpsc::Receiver<UnsentRequest>,
        profile: &'profile Profile,
    ) -> Self {
        Self { requests, profile }
    }

    /// The next request; pends for ever once every handle is gone.
    pub(super) async fn asked(&mut self) -> UnsentRequest {
        match self.requests.recv().await {
            Some(request) => request,
            None => std::future::pending().await,
        }
    }

    /// Serves `request` and yields once to the runtime of the owner thread, so a caller that asks
    /// again after each answer never holds up a task that the running command waits for.
    pub(super) async fn serve_one(&self, request: UnsentRequest) {
        self.serve(request);
        tokio::task::yield_now().await;
    }

    /// Serves the request that waits now, if any, with no await.
    pub(super) fn serve_a_waiting_request(&mut self) {
        if let Ok(request) = self.requests.try_recv() {
            self.serve(request);
        }
    }

    /// Takes no request more and serves the ones whose call was made before: a later call gets
    /// `Closed`, and no request that was taken is lost.
    pub(super) async fn serve_the_last(&mut self) {
        self.requests.close();
        while let Some(request) = self.requests.recv().await {
            self.serve(request);
        }
    }

    /// Runs `request` on the profile, with no await, and gives its answer.
    fn serve(&self, request: UnsentRequest) {
        match request {
            UnsentRequest::Store {
                account,
                network,
                text,
                replaces,
                reply,
            } => {
                let text = text.into_inner();
                let replaces = replaces.into_inner().map(HistoryRowId::to_core);
                let stored = self.profile.store_unsent(
                    account.into_inner().as_crypto(),
                    &network.into_inner(),
                    text.as_bytes(),
                    replaces.as_ref(),
                );
                drop(text);
                reply.send_sdk(stored.map(|row| UnsentText {
                    row: HistoryRowId::from_core(row),
                }));
            }
            UnsentRequest::Delete { row, reply } => {
                reply.send_sdk(self.profile.delete_unsent(&row.into_inner().to_core()));
            }
        }
    }
}

/// The answer of [`Handle::store_unsent`]: the text is in the profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnsentText {
    row: HistoryRowId,
}

impl UnsentText {
    /// The id of the text, the one its row in the chat history will have. Local data: it is never
    /// sent.
    #[must_use]
    pub const fn history_row(&self) -> HistoryRowId {
        self.row
    }
}

/// One unsent text as [`Handle::unsent_texts`] reads it, wiped on drop. No `Debug`, `Display`,
/// `Clone` or `Serialize`: it holds message plaintext.
pub struct StoredUnsentText {
    row: HistoryRowId,
    time_ms: u64,
    text: Zeroizing<Vec<u8>>,
}

impl StoredUnsentText {
    /// The id that [`Handle::store_unsent`] gave for the text.
    #[must_use]
    pub const fn history_row(&self) -> HistoryRowId {
        self.row
    }

    /// The local time the text was stored at, in milliseconds since 1970.
    #[must_use]
    pub const fn time_ms(&self) -> u64 {
        self.time_ms
    }

    /// The text: strict UTF-8.
    #[must_use]
    pub fn text(&self) -> &[u8] {
        &self.text
    }

    /// The text, wiped when the buffer drops.
    #[must_use]
    pub fn into_text(self) -> Zeroizing<Vec<u8>> {
        self.text
    }

    fn of(stored: StoredText) -> Self {
        Self {
            row: HistoryRowId::from_core(stored.id()),
            time_ms: stored.time_ms(),
            text: stored.into_text(),
        }
    }
}

/// The unsent texts of one account. No `Debug`, `Display`, `Clone` or `Serialize`: it holds message
/// plaintext.
pub struct UnsentTextList {
    texts: Vec<StoredUnsentText>,
    unreadable: usize,
}

impl UnsentTextList {
    /// The texts that read back, in the order they were stored.
    #[must_use]
    pub fn texts(&self) -> &[StoredUnsentText] {
        &self.texts
    }

    /// The texts that read back, in the order they were stored.
    #[must_use]
    pub fn into_texts(self) -> Vec<StoredUnsentText> {
        self.texts
    }

    /// How many stored rows of the account do not read back. They take room until the conversation
    /// or the contact is deleted.
    #[must_use]
    pub const fn unreadable(&self) -> usize {
        self.unreadable
    }

    /// The list of a stored read.
    pub(super) fn of(read: UnsentOfAccount) -> Self {
        Self {
            texts: read.texts.into_iter().map(StoredUnsentText::of).collect(),
            unreadable: read.unreadable,
        }
    }
}

/// The accounts that have an unsent text. No `Debug`, `Display`, `Clone` or `Serialize`: it names
/// contacts of the user.
pub struct AccountsWithUnsent {
    accounts: Vec<AccountId>,
    unreadable: usize,
}

impl AccountsWithUnsent {
    /// The accounts whose contact reads back, ascending by account bytes.
    #[must_use]
    pub fn accounts(&self) -> &[AccountId] {
        &self.accounts
    }

    /// How many accounts have an unsent row and no contact that reads back.
    #[must_use]
    pub const fn unreadable(&self) -> usize {
        self.unreadable
    }

    /// The accounts of a stored read.
    pub(super) fn of(read: UnsentAccounts) -> Self {
        Self {
            accounts: read
                .accounts
                .into_iter()
                .map(AccountId::from_crypto)
                .collect(),
            unreadable: read.unreadable,
        }
    }
}

impl Handle {
    /// Stores `text`, which the person sent to `account` in `network`, in the encrypted profile,
    /// and answers when it is there. Nothing sends it by itself, and no node is asked: the answer
    /// waits behind no command, also not behind one that waits for a node, only for the local step
    /// that runs, a change of the password for example. It cuts no command.
    ///
    /// With `replaces` the unsent text of that row goes in the same step, so an edited text is
    /// never there twice and never missing. When that text was deleted meanwhile, with its
    /// conversation for example, `text` is stored as a new one.
    ///
    /// The request is made when this is called, not when the future is polled. It runs also when
    /// the future is dropped and also when [`Handle::close`] is called after it, so a text whose
    /// answer nobody read can be there: read [`Handle::unsent_texts`] before storing the same text
    /// again.
    ///
    /// The unsent texts take at most half of each cap of the outbox.
    ///
    /// # Errors
    /// Nothing was stored after any of these. [`HandleError::Busy`] while another store or deletion
    /// of an unsent text waits. [`HandleError::Closed`] when the handle ended, or ends for a
    /// deletion of the profile. [`HandleError::Sdk`] with
    /// [`SdkError::ProfileNotAContact`](crate::error::SdkError::ProfileNotAContact),
    /// [`SdkError::NotKept`](crate::error::SdkError::NotKept) for an account that is not an
    /// accepted correspondent,
    /// [`SdkError::OwnDeviceRemoved`](crate::error::SdkError::OwnDeviceRemoved),
    /// [`SdkError::UnsentRefused`](crate::error::SdkError::UnsentRefused) when `replaces` names a
    /// text of another account or a message that is sent already,
    /// [`SdkError::OutboxFull`](crate::error::SdkError::OutboxFull), and for a failure of the
    /// database.
    pub fn store_unsent(
        &self,
        account: &AccountId,
        network: &NetworkId,
        text: OutgoingText,
        replaces: Option<HistoryRowId>,
    ) -> impl Future<Output = Result<UnsentText, HandleError>> + Send + use<> {
        let (reply, answer) = Reply::channel();
        let request = UnsentRequest::Store {
            account: Slot::new(*account),
            network: Slot::new(network.clone()),
            text: Slot::new(text),
            replaces: Slot::new(replaces),
            reply,
        };
        Call::queue(&self.unsent, request, answer, None)
    }

    /// Deletes the unsent text of `row`. It waits, is dropped and is refused at the call as
    /// [`Handle::store_unsent`].
    ///
    /// # Errors
    /// As [`Handle::store_unsent`] for [`HandleError::Busy`] and [`HandleError::Closed`];
    /// [`HandleError::Sdk`] with
    /// [`SdkError::UnsentRefused`](crate::error::SdkError::UnsentRefused) when there is no unsent
    /// text of `row`, and for a failure of the database.
    pub fn delete_unsent(
        &self,
        row: HistoryRowId,
    ) -> impl Future<Output = Result<(), HandleError>> + Send + use<> {
        let (reply, answer) = Reply::channel();
        let request = UnsentRequest::Delete {
            row: Slot::new(row),
            reply,
        };
        Call::queue(&self.unsent, request, answer, None)
    }

    /// Sends the unsent text of `row` to the account of `target` from the mailbox `receiver`
    /// names: [`Messenger::send_unsent`]. It is [`Handle::send`] with the text, the network and the
    /// row of the unsent text, and it waits behind the commands as that one does. The time of the
    /// message is the time of the send.
    ///
    /// The unsent text ends in the step that stores its message. So after any answer
    /// [`Handle::unsent_texts`] says where the text is: a row that is still there was not sent, and
    /// one that is gone has its message in the history or was deleted. A call that is dropped can
    /// still send the text, also after a read showed it as unsent: call again with the same `row`,
    /// which is sent once, and never store the text as a new one.
    ///
    /// # Errors
    /// The future gives [`HandleError::Sdk`] with
    /// [`SdkError::UnsentRefused`](crate::error::SdkError::UnsentRefused) when there is no unsent
    /// text of `row`, also when it is deleted while the send runs, and when it belongs to another
    /// account: nothing was sent. Else as [`Handle::send`].
    ///
    /// [`Messenger::send_unsent`]: crate::Messenger::send_unsent
    pub fn send_unsent<T: AsMessagingTarget + ?Sized>(
        &self,
        receiver: ReceiverId,
        target: &T,
        row: HistoryRowId,
    ) -> impl Future<Output = Result<SendReport, HandleError>> + Send + use<T> {
        self.call(|reply| Command::SendUnsent {
            receiver: Slot::new(receiver),
            target: Slot::new(target.messaging_target()),
            row: Slot::new(row),
            reply,
        })
    }

    /// The unsent texts of `account`, in the order they were stored, and how many rows of it do not
    /// read back. An account with none, also one that is no contact, has an empty list. Nothing is
    /// written and no node is asked.
    ///
    /// # Errors
    /// The future gives [`HandleError::Sdk`] when the database fails.
    pub fn unsent_texts(
        &self,
        account: &AccountId,
    ) -> impl Future<Output = Result<UnsentTextList, HandleError>> + Send + use<> {
        self.read(|reply| LocalRead::UnsentTexts {
            account: Slot::new(*account),
            reply,
        })
    }

    /// The accounts that have an unsent text, for a front end that starts: it reads the names of
    /// the stored texts and one contact row for each account, and no text. Nothing is written and
    /// no node is asked.
    ///
    /// # Errors
    /// The future gives [`HandleError::Sdk`] when the database fails.
    pub fn accounts_with_unsent(
        &self,
    ) -> impl Future<Output = Result<AccountsWithUnsent, HandleError>> + Send + use<> {
        self.read(|reply| LocalRead::AccountsWithUnsent { reply })
    }
}
