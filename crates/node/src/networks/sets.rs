// SPDX-License-Identifier: AGPL-3.0-only
//! The sets of stores beside the public one, and which of them answers a request
//! on a connection that named a network (ADR 0038 section 2.2).
//!
//! No code answers for a network that is not there: the empty set does, with the
//! same services over stores that never hold a row. The answers are equal because
//! the code is.

use std::{collections::HashMap, sync::Arc, time::Duration};

use pigeon_proto::{
    directory::DirectoryRequest,
    identity_records::NetworkId,
    mailbox_v1::{Request, notify::NotifyKind},
};

use super::{floor::Floor, health::SetHealth, need::Need};
use crate::{
    directory::DirectoryService,
    intro::{IntroService, sweep::run_watched_expiry_sweep},
    mailbox_v1::MailboxV1Service,
    notify::NotifyServing,
};

/// The services over the stores of one network.
pub struct NetworkSet {
    pub(super) directory: DirectoryService,
    pub(super) mailbox: Arc<MailboxV1Service>,
    pub(super) intro: Arc<IntroService>,
    pub(super) health: SetHealth,
}

impl NetworkSet {
    /// The directory of the network. No client reaches it until a connection can
    /// prove an account.
    #[must_use]
    pub const fn directory(&self) -> &DirectoryService {
        &self.directory
    }

    /// The mailboxes and the intro queues of the network.
    #[must_use]
    pub fn mailbox(&self) -> &MailboxV1Service {
        &self.mailbox
    }
}

/// Who answers a request, and which answers wait.
pub(crate) struct Route<S> {
    /// The service of the set.
    pub(crate) service: S,
    /// The floor of its answers.
    pub(crate) floor: Floor,
}

/// The sets of a node beside the public one.
pub struct ClientNetworks {
    pub(super) empty: NetworkSet,
    pub(super) private: HashMap<NetworkId, NetworkSet>,
}

impl ClientNetworks {
    /// The set of `network`, when the node serves it: it runs, and no damage
    /// closed it.
    #[must_use]
    pub fn served(&self, network: &NetworkId) -> Option<&NetworkSet> {
        self.private
            .get(network)
            .filter(|set| !set.health.is_closed())
    }

    /// The set that answers a request of kind `need` on a connection that named
    /// `network`, and the floor of the answers. No connection can prove an account
    /// yet, so whatever needs one goes to the empty set.
    fn set_for(&self, network: &NetworkId, need: Need) -> (&NetworkSet, Floor) {
        match need {
            Need::MailboxKey => (
                self.served(network).unwrap_or(&self.empty),
                Floor::UnlessSuccess,
            ),
            Need::Membership | Need::Linking => (&self.empty, Floor::Always),
        }
    }

    /// The directory that answers `request` on a connection that named `network`.
    pub(crate) fn directory(
        &self,
        network: &NetworkId,
        request: &DirectoryRequest,
    ) -> Route<DirectoryService> {
        let (set, floor) = self.set_for(network, Need::of_directory(request));
        Route {
            service: set.directory.clone().in_network(network.clone()),
            floor,
        }
    }

    /// The mailbox service for `request` on a connection that named `network`.
    pub(crate) fn mailbox(
        &self,
        network: &NetworkId,
        request: &Request,
    ) -> Route<Arc<MailboxV1Service>> {
        let (set, floor) = self.set_for(network, Need::of_mailbox(request));
        Route {
            service: Arc::clone(&set.mailbox),
            floor,
        }
    }

    /// The notify service for a stream of `kind` on a connection that named
    /// `network`.
    pub(crate) fn notify(
        &self,
        network: &NetworkId,
        kind: NotifyKind,
    ) -> Option<Route<NotifyServing>> {
        let (set, floor) = self.set_for(network, Need::of_notify(kind));
        set.mailbox
            .notify()
            .cloned()
            .map(|service| Route { service, floor })
    }

    /// The periodic expiry of the intro queues of every private network, forever:
    /// spawn it and abort the task at shutdown. The empty set has nothing to
    /// expire.
    pub fn expiry_sweeps(&self, every: Duration) -> impl Future<Output = ()> + Send + 'static {
        let sweeps: Vec<_> = self
            .private
            .values()
            .map(|set| {
                let health = set.health.clone();
                run_watched_expiry_sweep(Arc::clone(&set.intro), every, move |error| {
                    health.note(error);
                })
            })
            .collect();
        async move {
            libp2p::futures::future::join_all(sweeps).await;
        }
    }
}
