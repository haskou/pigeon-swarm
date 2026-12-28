// SPDX-License-Identifier: AGPL-3.0-only
//! The calls of the chat runtime's life on the open account: the re-check of
//! the own device list, the rotation rounds, the change and the renewal of the
//! username, the inbox, the receive loop, the text of a message that the person
//! sends, and the close.
//!
//! [`Account`] is the one door of these calls. The library handle serves it in
//! the app; a recording double serves it in the tests of the open, the loop, the
//! tick and the quit, which the library cannot run without a node.

use std::future::Future;
use std::time::Duration;

use pigeon_sdk::{
    AccountId, Handle, HandleError, HistoryRowId, InboxOutcome, NetworkId, NetworkNodes, NodeRoles,
    OutgoingText, ReceiverId, RecheckSettings,
};

use super::own_node::{self, NotItself};
use super::session::LastRenewal;
use super::username::{self, Renewal, renew_if_due};
use crate::backend::account_at::NodeSays;
use crate::backend::mapping::removal_wait;
use crate::backend::sdk_first_run::node::kept;
use crate::port::chat::AccountKey;
use crate::port::devices::RemovalWait;
use crate::port::first_run::{NodeRefusal, SavedNode};
use crate::port::username::{OwnName, UsernameWrite};

/// The calls the runtime makes on its account from the open to the quit.
pub(super) trait Account: Clone + 'static {
    /// Names one open inbox of the account.
    type Inbox: Copy + 'static;

    /// Starts the re-check of the own device list over `networks`.
    fn start_own_list_recheck(
        &self,
        networks: Vec<NetworkNodes>,
        settings: RecheckSettings,
    ) -> impl Future<Output = Result<(), HandleError>>;

    /// Runs the rotation rounds that are due.
    fn run_due_rotations(
        &self,
        network: &NetworkId,
        roles: &NodeRoles,
    ) -> impl Future<Output = Result<(), HandleError>>;

    /// Why the removal of a device is not finished, one for each mailbox that
    /// waits. No node is asked.
    fn removal_waits(&self) -> impl Future<Output = Result<Vec<RemovalWait>, HandleError>>;

    /// Renews the own username in `network` when that is due.
    fn renew_username(
        &self,
        network: &NetworkId,
        roles: &NodeRoles,
    ) -> impl Future<Output = Renewal>;

    /// Makes the change `write` of the own username in `network`.
    fn change_username(
        &self,
        network: &NetworkId,
        roles: &NodeRoles,
        write: &UsernameWrite,
    ) -> impl Future<Output = Result<(), HandleError>>;

    /// The own username in `network` that this device holds. `last` is what the
    /// last renewal of this run came to.
    fn own_username(
        &self,
        network: &NetworkId,
        last: LastRenewal,
    ) -> impl Future<Output = Result<Option<OwnName>, HandleError>>;

    /// Whether the own node `node` answers. This is no call of the library: it
    /// runs beside its one thread.
    fn node_answers(&self, node: &str) -> impl Future<Output = Result<(), NotItself>>;

    /// The node the account keeps, from its encrypted profile. No node is asked.
    fn kept_node(&self) -> impl Future<Output = Result<Option<SavedNode>, NodeRefusal>>;

    /// What the node `node` says about the account `own`. This is no call of the
    /// library's one thread: it runs beside it.
    fn says_of_account(&self, node: &str, own: AccountKey) -> impl Future<Output = NodeSays>;

    /// Opens the inbox of `network`.
    fn publish_inbox(
        &self,
        network: &NetworkId,
        roles: &NodeRoles,
    ) -> impl Future<Output = Result<Self::Inbox, HandleError>>;

    /// Reads `inbox` for at most `window`, asking the node every `interval`.
    fn receive(
        &self,
        inbox: Self::Inbox,
        window: Duration,
        interval: Duration,
    ) -> impl Future<Output = Result<InboxOutcome, HandleError>>;

    /// Tells the nodes that what the last read of `inbox` gave was taken.
    fn confirm_delivered(
        &self,
        inbox: Self::Inbox,
    ) -> impl Future<Output = Result<(), HandleError>>;

    /// Writes `text`, which the person sends to `account` in `network`, to the
    /// profile, in the place of the text `replaces`. The request is made by this
    /// call and not by the first poll, and it waits for no call that asks a node.
    fn store_unsent(
        &self,
        account: &AccountId,
        network: &NetworkId,
        text: OutgoingText,
        replaces: Option<HistoryRowId>,
    ) -> impl Future<Output = Result<HistoryRowId, HandleError>> + 'static + use<Self>;

    /// Closes the account: its key is wiped and the lock of the profile is
    /// free once the future is ready.
    fn close(&self) -> impl Future<Output = Result<(), HandleError>>;
}

impl Account for Handle {
    type Inbox = ReceiverId;

    fn start_own_list_recheck(
        &self,
        networks: Vec<NetworkNodes>,
        settings: RecheckSettings,
    ) -> impl Future<Output = Result<(), HandleError>> {
        Self::start_own_list_recheck(self, networks, settings)
    }

    async fn run_due_rotations(
        &self,
        network: &NetworkId,
        roles: &NodeRoles,
    ) -> Result<(), HandleError> {
        Self::run_due_rotations(self, network, roles)
            .await
            .map(|_report| ())
    }

    async fn removal_waits(&self) -> Result<Vec<RemovalWait>, HandleError> {
        let waiting = self.rotation_status().await?;
        Ok(waiting
            .iter()
            .map(|rotation| removal_wait(rotation.cause()))
            .collect())
    }

    fn renew_username(
        &self,
        network: &NetworkId,
        roles: &NodeRoles,
    ) -> impl Future<Output = Renewal> {
        renew_if_due(self, network, roles)
    }

    async fn change_username(
        &self,
        network: &NetworkId,
        roles: &NodeRoles,
        write: &UsernameWrite,
    ) -> Result<(), HandleError> {
        username::change(self, network, roles, write)
            .await
            .map(|_outcome| ())
    }

    fn own_username(
        &self,
        network: &NetworkId,
        last: LastRenewal,
    ) -> impl Future<Output = Result<Option<OwnName>, HandleError>> {
        username::read(self, network, last)
    }

    fn node_answers(&self, node: &str) -> impl Future<Output = Result<(), NotItself>> {
        own_node::ask(node)
    }

    async fn kept_node(&self) -> Result<Option<SavedNode>, NodeRefusal> {
        kept(self.stored_node().await)
    }

    fn says_of_account(&self, node: &str, own: AccountKey) -> impl Future<Output = NodeSays> {
        crate::backend::account_at::ask(node, own)
    }

    fn publish_inbox(
        &self,
        network: &NetworkId,
        roles: &NodeRoles,
    ) -> impl Future<Output = Result<ReceiverId, HandleError>> {
        Self::publish_inbox(self, network, roles)
    }

    fn receive(
        &self,
        inbox: ReceiverId,
        window: Duration,
        interval: Duration,
    ) -> impl Future<Output = Result<InboxOutcome, HandleError>> {
        Self::receive(self, inbox, window, interval)
    }

    fn confirm_delivered(
        &self,
        inbox: ReceiverId,
    ) -> impl Future<Output = Result<(), HandleError>> {
        Self::confirm_delivered(self, inbox)
    }

    fn store_unsent(
        &self,
        account: &AccountId,
        network: &NetworkId,
        text: OutgoingText,
        replaces: Option<HistoryRowId>,
    ) -> impl Future<Output = Result<HistoryRowId, HandleError>> + 'static + use<> {
        let stored = Self::store_unsent(self, account, network, text, replaces);
        async move { stored.await.map(|text| text.history_row()) }
    }

    fn close(&self) -> impl Future<Output = Result<(), HandleError>> {
        Self::close(self)
    }
}

#[cfg(test)]
pub(super) mod recording;
#[cfg(test)]
mod tests;
