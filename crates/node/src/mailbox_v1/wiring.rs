// SPDX-License-Identifier: AGPL-3.0-only
//! The production wiring of `/pigeon/mailbox/1`: the one function that `main`
//! and the end-to-end tests both call, so a test runs the wiring of the binary
//! and not a lookalike.

use std::{path::Path, sync::Arc, time::Duration};

use libp2p::PeerId;
use pigeon_crypto::clock::Clock;

use super::{
    ConfirmParts, ConfirmService, ConfirmSetupError, MailboxV1Service, WriteParts, WriteService,
    WriteSetupError,
    replay::{ConfirmState, ReplayWindowError},
};
use crate::{
    challenge::{ChallengeBook, ChallengeSetupError},
    config::{Config, NotifyLimitsError, SetLimits, SetLimitsError},
    connection_gate::PrefixLengthError,
    directory::DirectoryStores,
    intro::{
        IntroService,
        wiring::{IntroWiring, IntroWiringError},
    },
    linking::{
        DirectoryStoredAccounts, LinkingLimits, LinkingMode, LinkingParts, LinkingService,
        PublishRateError,
    },
    nonce_source::NonceSource,
    notify::{ClosingRegistry, NotifyHub, NotifyServing, SubscribeAuth, SubscribeAuthSetupError},
    read_auth::{MailboxReadAuth, ReadAuthSetupError},
    registration::RegistrationService,
    registry::MailboxRegistry,
    store::{MailboxStore, SqliteMailboxStore},
};

/// Why the service of `/pigeon/mailbox/1` could not be built. Each variant
/// stops the node.
#[derive(Debug, thiserror::Error)]
pub enum MailboxV1WiringError {
    /// A prefix length of the challenge limits is out of range.
    #[error(transparent)]
    PrefixLengths(#[from] PrefixLengthError),
    /// The challenge limits do not fit the clock.
    #[error("cannot set up the challenge book")]
    Challenges(#[from] ChallengeSetupError),
    /// The limits of the stores are refused.
    #[error("invalid limits of the stores")]
    Limits(#[from] SetLimitsError),
    /// The intro queues could not be opened.
    #[error(transparent)]
    Intro(#[from] IntroWiringError),
    /// The publish rate of the linking bundles is refused.
    #[error(transparent)]
    PublishRate(#[from] PublishRateError),
    /// The read authorization could not be set up.
    #[error(transparent)]
    ReadAuth(#[from] ReadAuthSetupError),
    /// The replay window is refused.
    #[error(transparent)]
    ReplayWindow(#[from] ReplayWindowError),
    /// The stand-in write key could not be made.
    #[error(transparent)]
    WriteSetup(#[from] WriteSetupError),
    /// The stand-in mailbox key of the confirm could not be made.
    #[error(transparent)]
    ConfirmSetup(#[from] ConfirmSetupError),
    /// The notify caps are refused.
    #[error(transparent)]
    NotifyLimits(#[from] NotifyLimitsError),
    /// The stand-in mailbox key of the notify subscribe could not be made.
    #[error(transparent)]
    NotifySetup(#[from] SubscribeAuthSetupError),
}

/// What `/pigeon/mailbox/1` is made of: the service for the node, and the intro
/// service that the expiry sweep and the linking code also use.
pub struct MailboxV1Parts {
    /// The service the node answers requests with.
    pub service: MailboxV1Service,
    /// The intro queues behind it.
    pub intro: Arc<IntroService>,
}

/// What every set of stores of a node shares: its identity, its clock, the
/// one challenge book, the source of the nonces and the hub of the notify
/// streams with its caps. There is one client endpoint, so they are the node's and
/// not a network's.
#[derive(Clone)]
pub struct NodeShared {
    node_peer_id: PeerId,
    clock: Arc<dyn Clock>,
    challenges: Arc<ChallengeBook>,
    /// How long a challenge and an unauthenticated notify stream live.
    challenge_ttl: Duration,
    nonce_source: Arc<dyn NonceSource>,
    notices: NotifyHub,
}

impl NodeShared {
    /// The shared parts of the node `node_peer_id`, sized by `config`. The nonces
    /// of the challenges and of the notify streams come from `nonce_source`.
    ///
    /// # Errors
    /// [`MailboxV1WiringError`] when a limit is refused.
    pub fn new(
        config: &Config,
        node_peer_id: &PeerId,
        clock: &Arc<dyn Clock>,
        nonce_source: Arc<dyn NonceSource>,
    ) -> Result<Self, MailboxV1WiringError> {
        let limits = config.challenge_limits()?;
        let challenge_ttl = limits.ttl;
        Ok(Self {
            node_peer_id: *node_peer_id,
            clock: Arc::clone(clock),
            challenges: Arc::new(ChallengeBook::new(
                limits,
                Arc::clone(clock),
                Arc::clone(&nonce_source),
            )?),
            challenge_ttl,
            nonce_source,
            notices: NotifyHub::new(config.notify_limits()?),
        })
    }

    /// The identity of the client endpoint, which every proof of a client is bound
    /// to, in whatever network.
    pub(crate) const fn node_peer_id(&self) -> &PeerId {
        &self.node_peer_id
    }

    /// The same parts for another set: a landing there wakes no stream of this
    /// one.
    pub(crate) fn for_another_set(&self) -> Self {
        Self {
            notices: self.notices.for_another_set(),
            ..self.clone()
        }
    }
}

/// The three ports of one mailbox database.
pub struct MailboxPorts {
    registry: Arc<dyn MailboxRegistry>,
    store: Arc<dyn MailboxStore>,
    confirms: Arc<dyn ConfirmState>,
}

impl MailboxPorts {
    /// The ports of `store`. The confirm floor and the confirmed set are its own
    /// tables, so the write check reads, and a confirm changes, the state that
    /// survives a restart, in the file and under the lock of the blobs it deletes
    /// (ADR 0021 section 2.8, audit A02).
    #[must_use]
    pub fn of<S>(store: &Arc<S>) -> Self
    where
        S: MailboxRegistry + MailboxStore + ConfirmState + 'static,
    {
        Self {
            registry: store.clone(),
            store: store.clone(),
            confirms: store.clone(),
        }
    }
}

/// What the service of one network is built from.
pub struct SetParts<'set> {
    /// The folder of the files of the set.
    pub folder: &'set Path,
    /// The limits and the admission of the set.
    pub limits: &'set SetLimits,
    /// Whether the network serves device linking (ADR 0025 section 2.6): only the
    /// public one does.
    pub linking: LinkingMode,
    /// The directory records of the network.
    pub directory: &'set DirectoryStores,
    /// The mailboxes of the network.
    pub mailboxes: MailboxPorts,
}

/// Builds the service of `/pigeon/mailbox/1` for the public network, over the parts
/// it makes for the node.
///
/// # Errors
/// [`MailboxV1WiringError`] when a limit is refused or the intro database cannot
/// be opened.
pub fn build(
    config: &Config,
    store: &Arc<SqliteMailboxStore>,
    directory: &DirectoryStores,
    node_peer_id: &PeerId,
    clock: &Arc<dyn Clock>,
    nonce_source: Arc<dyn NonceSource>,
) -> Result<MailboxV1Parts, MailboxV1WiringError> {
    let shared = NodeShared::new(config, node_peer_id, clock, nonce_source)?;
    build_public(config, &shared, store, directory)
}

/// Builds the service of `/pigeon/mailbox/1` for the public network of the node
/// with the parts `shared`.
///
/// # Errors
/// As [`build`].
pub fn build_public(
    config: &Config,
    shared: &NodeShared,
    store: &Arc<SqliteMailboxStore>,
    directory: &DirectoryStores,
) -> Result<MailboxV1Parts, MailboxV1WiringError> {
    build_set(
        config,
        shared,
        &SetParts {
            folder: &config.data_dir,
            limits: &config.public_limits()?,
            linking: LinkingMode::Public,
            directory,
            mailboxes: MailboxPorts::of(store),
        },
    )
}

/// Builds the service of `/pigeon/mailbox/1` for one network: `Register` under the
/// admission of the set, `Get` under the mailbox key, `Put` under the write proof
/// within `--put-replay-window-secs`, `ConfirmMailbox` under the mailbox key within
/// the same window, the notify streams of the mailboxes and the intro queues under
/// the caps of `--max-notify-streams` (ADR 0036), the intro requests (`ConfirmIntro`
/// included) over the intro queues, and the device-linking requests over the
/// in-memory linking registry (ADR 0025 §2.6), all over the one challenge book that
/// `--challenge-*` and `--max-challenges*` size.
///
/// # Errors
/// [`MailboxV1WiringError`] when a limit is refused or the intro database cannot
/// be opened.
pub fn build_set(
    config: &Config,
    shared: &NodeShared,
    set: &SetParts<'_>,
) -> Result<MailboxV1Parts, MailboxV1WiringError> {
    let NodeShared {
        node_peer_id,
        clock,
        challenges,
        challenge_ttl,
        nonce_source,
        notices,
    } = shared;
    let MailboxPorts {
        registry,
        store,
        confirms,
    } = &set.mailboxes;
    let intro = IntroWiring {
        data_dir: set.folder,
        limits: set.limits.intro,
        directory: set.directory,
        node_peer_id,
        challenges: challenges.clone(),
        clock: clock.clone(),
    }
    .open()?;
    let linking = Arc::new(LinkingService::new(LinkingParts {
        clock: clock.clone(),
        challenges: challenges.clone(),
        intro: intro.clone(),
        window: config.write.replay_window()?,
        mode: set.linking,
        accounts: Arc::new(DirectoryStoredAccounts::new(set.directory.service())),
        limits: LinkingLimits {
            publish_rate: config.linking_publish_rate()?,
            linking_reserve_bytes: set.limits.intro.linking_reserve_bytes(),
            max_tracked_prefixes: linking_bucket_cap(config),
        },
    }));
    intro.bind_notices(notices.clone());
    let notify = NotifyServing::new(
        notices.clone(),
        Arc::new(SubscribeAuth::new(
            node_peer_id,
            registry.clone(),
            Some(intro.clone()),
        )?),
        nonce_source.clone(),
        *challenge_ttl,
    );
    let reads = MailboxReadAuth::new(registry.clone(), challenges.clone())?;
    let window = config.write.replay_window()?;
    let writes = WriteService::new(WriteParts {
        registry: registry.clone(),
        store: store.clone(),
        confirms: confirms.clone(),
        clock: clock.clone(),
        window,
    })?
    .with_notices(notices.clone());
    let confirms = ConfirmService::new(ConfirmParts {
        registry: registry.clone(),
        confirms: confirms.clone(),
        clock: clock.clone(),
        window,
    })?;
    let registry = Arc::new(ClosingRegistry::new(registry.clone(), notices.clone()));
    let service = MailboxV1Service::new(
        RegistrationService::new(registry, set.limits.registrations, clock.clone()),
        Arc::new(reads),
        writes,
        store.clone(),
    )
    .serving_intro(intro.clone())
    .serving_linking(linking)
    .serving_confirms(Arc::new(confirms))
    .serving_notify(notify);
    Ok(MailboxV1Parts { service, intro })
}

/// How many source prefixes the publish rate of the linking bundles tracks:
/// `--max-incoming-connections` (ND5, ADR 0025 section 2.6.6). It is not the
/// total of parked request buckets (`--max-parked-request-buckets`),
/// which the operator may set far higher, and not a new setting.
fn linking_bucket_cap(config: &Config) -> usize {
    usize::try_from(config.max_incoming_connections).unwrap_or(usize::MAX)
}

#[cfg(test)]
mod tests {
    use clap::Parser as _;

    use super::*;

    #[test]
    fn the_linking_bucket_cap_stays_the_incoming_total() {
        let config = Config::try_parse_from([
            "pigeon-node",
            "--max-incoming-connections",
            "100",
            "--max-parked-request-buckets",
            "5000",
        ])
        .unwrap();
        assert_eq!(linking_bucket_cap(&config), 100);
    }
}
