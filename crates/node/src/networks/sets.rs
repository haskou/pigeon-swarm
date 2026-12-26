// SPDX-License-Identifier: AGPL-3.0-only
//! The sets of stores beside the public one, and which of them answers a request
//! on a connection that named a network (ADR 0038 section 2.2).
//!
//! No code answers for a network that is not there: the empty set does, with the
//! same services over stores that never hold a row. The answers are equal because
//! the code is.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
};

use pigeon_crypto::network_access_proof::ProvenDevice;
use pigeon_proto::{
    directory::{DirectoryRequest, DirectoryResponse, ProveAccess},
    identity_records::NetworkId,
    mailbox_v1::{Request, notify::NotifyKind},
};

use super::{
    access::{Candidate, Route, Routed},
    floor::Floor,
    health::SetHealth,
    need::Need,
};
use crate::{
    directory::DirectoryService,
    intro::{IntroService, sweep::run_watched_expiry_sweep},
    mailbox_v1::MailboxV1Service,
    notify::NotifyServing,
    records::members::{Claim, LOOK_EVERY, MemberWatch, Members, run_member_watch},
};

/// The services over the stores of one network.
pub struct NetworkSet {
    pub(super) directory: DirectoryService,
    pub(super) mailbox: Arc<MailboxV1Service>,
    pub(super) intro: Arc<IntroService>,
    /// The members in memory; the empty set has none.
    pub(super) members: Option<Arc<Members>>,
    /// What keeps them in step with the commands of the owner.
    pub(super) watch: Option<Arc<Mutex<MemberWatch>>>,
    pub(super) health: SetHealth,
}

impl NetworkSet {
    /// The directory of the network. A client reaches it with the proof of an account
    /// of a member.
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
    /// `network` when no member asks, and the floor of the answers.
    fn set_for(&self, network: &NetworkId, need: Need) -> (&NetworkSet, Floor) {
        match need {
            Need::MailboxKey => (
                self.served(network).unwrap_or(&self.empty),
                Floor::UnlessSuccess,
            ),
            Need::Challenge => (&self.empty, Floor::UnlessSuccess),
            Need::Membership | Need::Linking => (&self.empty, Floor::Always),
        }
    }

    /// The set of `network`, for a request of kind `need` that needs a member, when
    /// the memory has `device` as one. It reads no file.
    fn member_set(
        &self,
        network: &NetworkId,
        need: Need,
        device: Option<&ProvenDevice>,
    ) -> Option<(Candidate, &NetworkSet)> {
        let device = device.filter(|_| need == Need::Membership)?;
        let set = self.served(network)?;
        let members = set.members.as_ref()?;
        members
            .pass(&Claim::proven(device))
            .then(|| (Candidate::new(members, device), set))
    }

    /// The directory that answers `request` on a connection that named `network` and
    /// proved `device`, if any.
    pub(crate) fn directory(
        &self,
        network: &NetworkId,
        device: Option<&ProvenDevice>,
        request: &DirectoryRequest,
    ) -> Routed<DirectoryService> {
        let need = Need::of_directory(request);
        let of = |set: &NetworkSet| set.directory.clone().in_network(network.clone());
        let (set, floor) = self.set_for(network, need);
        let member = self.member_set(network, need, device);
        Routed::of(
            Route {
                service: of(set),
                floor,
            },
            member.map(|(candidate, set)| (candidate, of(set))),
        )
    }

    /// The mailbox service for `request` on a connection that named `network` and
    /// proved `device`, if any.
    pub(crate) fn mailbox(
        &self,
        network: &NetworkId,
        device: Option<&ProvenDevice>,
        request: &Request,
    ) -> Routed<Arc<MailboxV1Service>> {
        let need = Need::of_mailbox(request);
        let (set, floor) = self.set_for(network, need);
        let member = self.member_set(network, need, device);
        Routed::of(
            Route {
                service: Arc::clone(&set.mailbox),
                floor,
            },
            member.map(|(candidate, set)| (candidate, Arc::clone(&set.mailbox))),
        )
    }

    /// The notify service for a stream of `kind` on a connection that named
    /// `network` and proved `device`, if any.
    pub(crate) fn notify(
        &self,
        network: &NetworkId,
        device: Option<&ProvenDevice>,
        kind: NotifyKind,
    ) -> Option<Routed<NotifyServing>> {
        let need = Need::of_notify(kind);
        let of = |set: &NetworkSet| set.mailbox.notify().cloned();
        let (set, floor) = self.set_for(network, need);
        let member = self.member_set(network, need, device);
        Some(Routed::of(
            Route {
                service: of(set)?,
                floor,
            },
            member.and_then(|(candidate, set)| Some((candidate, of(set)?))),
        ))
    }

    /// The answer to `proof` on a connection in the network `opened`, `None` for one
    /// that opened none: the networks of that connection that the account of `device`
    /// is in, and the public one where none was opened (ADR 0039 section 2.1).
    /// `device` is what the proof proved, `None` for a proof that failed. It blocks.
    ///
    /// The memory of every private network is asked about what the proof claims, also
    /// for a failed one, so a refusal costs the same whatever the reason. A file is read
    /// only for a device that proved its account and that the memory has.
    #[must_use]
    pub fn proof_answer(
        &self,
        opened: Option<&NetworkId>,
        proof: &ProveAccess,
        device: Option<&ProvenDevice>,
    ) -> DirectoryResponse {
        let claim = Claim::of(proof);
        let mut networks = Vec::new();
        let mut incomplete = false;
        if opened.is_none() {
            networks.push(NetworkId::public());
        }
        for (network, set) in &self.private {
            let Some(members) = &set.members else {
                continue;
            };
            let passed = members.pass(&claim);
            let asked = opened.is_none_or(|opened| opened == network) && !set.health.is_closed();
            let Some(device) = device.filter(|_| passed && asked) else {
                continue;
            };
            match members.file_admits(device) {
                Ok(true) => networks.push(network.clone()),
                Ok(false) => {}
                Err(_) => incomplete = true,
            }
        }
        networks.sort_unstable();
        DirectoryResponse::ProveAccess {
            networks,
            incomplete,
        }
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

    /// The look, every second, for the members that the owner added or removed beside
    /// the running node, forever: spawn it and abort the task at shutdown.
    pub fn member_looks(&self) -> impl Future<Output = ()> + Send + 'static {
        let looks: Vec<_> = self
            .private
            .values()
            .filter_map(|set| set.watch.clone())
            .map(|watch| run_member_watch(watch, LOOK_EVERY))
            .collect();
        async move {
            libp2p::futures::future::join_all(looks).await;
        }
    }
}

#[cfg(test)]
mod tests;
