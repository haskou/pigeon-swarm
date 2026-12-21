// SPDX-License-Identifier: AGPL-3.0-only
//! The production wiring of `/pigeon/mailbox/1`: the one function that `main`
//! and the end-to-end tests both call, so a test runs the wiring of the binary
//! and not a lookalike.

use std::sync::Arc;

use libp2p::PeerId;
use pigeon_crypto::clock::Clock;

use super::{
    ConfirmParts, ConfirmService, ConfirmSetupError, MailboxV1Service, WriteParts, WriteService,
    WriteSetupError, replay::ReplayWindowError,
};
use crate::{
    challenge::{ChallengeBook, ChallengeSetupError},
    config::{Config, NotifyLimitsError},
    connection_gate::PrefixLengthError,
    directory::DirectoryStores,
    intro::{
        IntroLimitsError, IntroService,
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
    store::SqliteMailboxStore,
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
    /// The intro limits are refused.
    #[error("invalid intro limits")]
    IntroLimits(#[from] IntroLimitsError),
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

/// Builds the service of `/pigeon/mailbox/1`: `Register` under the owner's
/// admission policy (closed unless `--mailbox-admission token` or `open`), `Get` under the
/// mailbox key, `Put` under the write proof within `--put-replay-window-secs`,
/// `ConfirmMailbox` under the mailbox key within the same window, the notify
/// streams of the mailboxes and the intro queues under the caps of
/// `--max-notify-streams` (ADR 0036), the intro requests (`ConfirmIntro` included) over the intro queues, and the
/// device-linking requests over the in-memory linking registry (ADR 0025
/// §2.6), all over the one challenge book that `--challenge-*` and
/// `--max-challenges*` size and whose nonces come from `nonce_source`.
///
/// The confirm floor and the confirmed set are the store's own tables
/// (`SqliteMailboxStore` is the [`ConfirmState`](super::replay::ConfirmState)),
/// so the write check reads, and a confirm changes, the state that survives a
/// restart, in the file and under the lock of the blobs it deletes (ADR 0021
/// section 2.8, audit A02).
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
    let challenge_limits = config.challenge_limits()?;
    let challenges = Arc::new(ChallengeBook::new(
        challenge_limits,
        clock.clone(),
        Arc::clone(&nonce_source),
    )?);
    let intro_limits = config.intro_limits()?;
    let intro = IntroWiring {
        data_dir: &config.data_dir,
        limits: intro_limits,
        directory,
        node_peer_id,
        challenges: challenges.clone(),
        clock: clock.clone(),
    }
    .open()?;
    // The temporary bundles of device linking (ADR 0025 §2.6). The mode is an
    // internal setting: a public node serves linking; a private network
    // node passes `Private` (ND1).
    let linking = Arc::new(LinkingService::new(LinkingParts {
        clock: clock.clone(),
        challenges: challenges.clone(),
        intro: intro.clone(),
        window: config.write.replay_window()?,
        mode: LinkingMode::Public,
        accounts: Arc::new(DirectoryStoredAccounts::new(directory.service())),
        limits: LinkingLimits {
            publish_rate: config.linking_publish_rate()?,
            linking_reserve_bytes: intro_limits.linking_reserve_bytes(),
            max_tracked_prefixes: linking_bucket_cap(config),
        },
    }));
    let notices = NotifyHub::new(config.notify_limits()?);
    intro.bind_notices(notices.clone());
    let notify = NotifyServing::new(
        notices.clone(),
        Arc::new(SubscribeAuth::new(
            node_peer_id,
            store.clone(),
            Some(intro.clone()),
        )?),
        nonce_source,
        challenge_limits.ttl,
    );
    let reads = MailboxReadAuth::new(store.clone(), challenges)?;
    let window = config.write.replay_window()?;
    let writes = WriteService::new(WriteParts {
        registry: store.clone(),
        store: store.clone(),
        confirms: store.clone(),
        clock: clock.clone(),
        window,
    })?
    .with_notices(notices.clone());
    let confirms = ConfirmService::new(ConfirmParts {
        registry: store.clone(),
        confirms: store.clone(),
        clock: clock.clone(),
        window,
    })?;
    let registry = Arc::new(ClosingRegistry::new(store.clone(), notices));
    let service = MailboxV1Service::new(
        RegistrationService::new(registry, config.admission_policy(), clock.clone()),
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
