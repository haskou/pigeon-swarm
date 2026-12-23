// SPDX-License-Identifier: AGPL-3.0-only
//! The calls of the chat runtime's life on the open account: the re-check of
//! the own device list, the rotation rounds, the renewal of the username, the
//! inbox, the receive loop and the close.
//!
//! [`Account`] is the one door of these calls. The library handle serves it in
//! the app; a recording double serves it in the tests of the open, the loop, the
//! tick and the quit, which the library cannot run without a node.

use std::future::Future;
use std::time::Duration;

use pigeon_sdk::{
    Handle, HandleError, InboxOutcome, NetworkId, NetworkNodes, NodeRoles, ReceiverId,
    RecheckSettings,
};

use super::session::LastRenewal;
use super::username::{self, Renewal, renew_if_due};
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

    /// Stops the re-check; nothing happens when none runs.
    fn stop_own_list_recheck(&self) -> impl Future<Output = Result<(), HandleError>>;

    /// Runs the rotation rounds that are due.
    fn run_due_rotations(
        &self,
        network: &NetworkId,
        roles: &NodeRoles,
    ) -> impl Future<Output = Result<(), HandleError>>;

    /// Renews the own username in `network` when that is due.
    fn renew_username(
        &self,
        network: &NetworkId,
        roles: &NodeRoles,
    ) -> impl Future<Output = Renewal>;

    /// Asks for `write` in the place of a renewal: what the person chose, after
    /// the step that carried it expired.
    fn ask_again(
        &self,
        network: &NetworkId,
        roles: &NodeRoles,
        write: &UsernameWrite,
    ) -> impl Future<Output = Renewal>;

    /// The own username in `network` that this device holds.
    fn own_username(
        &self,
        network: &NetworkId,
    ) -> impl Future<Output = Result<Option<OwnName>, HandleError>>;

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

    fn stop_own_list_recheck(&self) -> impl Future<Output = Result<(), HandleError>> {
        Self::stop_own_list_recheck(self)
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

    fn renew_username(
        &self,
        network: &NetworkId,
        roles: &NodeRoles,
    ) -> impl Future<Output = Renewal> {
        renew_if_due(self, network, roles)
    }

    fn ask_again(
        &self,
        network: &NetworkId,
        roles: &NodeRoles,
        write: &UsernameWrite,
    ) -> impl Future<Output = Renewal> {
        username::ask_again(self, network, roles, write)
    }

    fn own_username(
        &self,
        network: &NetworkId,
    ) -> impl Future<Output = Result<Option<OwnName>, HandleError>> {
        username::read(self, network, LastRenewal::KeysKept)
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

    fn close(&self) -> impl Future<Output = Result<(), HandleError>> {
        Self::close(self)
    }
}

#[cfg(test)]
pub(super) mod recording;
#[cfg(test)]
mod tests;
