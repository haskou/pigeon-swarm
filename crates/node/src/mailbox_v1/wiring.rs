// SPDX-License-Identifier: AGPL-3.0-only
//! The production wiring of `/pigeon/mailbox/1`: the one function that `main`
//! and the end-to-end tests both call, so a test runs the wiring of the binary
//! and not a lookalike (PS-527, PS-515).

use std::sync::Arc;

use libp2p::PeerId;
use pigeon_crypto::clock::Clock;

use super::MailboxV1Service;
use crate::{
    challenge::{ChallengeBook, ChallengeSetupError},
    config::Config,
    directory::DirectoryStores,
    intro::{
        IntroLimitsError, IntroService,
        wiring::{IntroWiring, IntroWiringError},
    },
    read_auth::{MailboxReadAuth, ReadAuthSetupError},
    registration::RegistrationService,
    store::SqliteMailboxStore,
};

/// Why the service of `/pigeon/mailbox/1` could not be built. Each variant
/// stops the node.
#[derive(Debug, thiserror::Error)]
pub enum MailboxV1WiringError {
    /// The challenge limits do not fit the clock.
    #[error("cannot set up the challenge book: {0}")]
    Challenges(#[from] ChallengeSetupError),
    /// The intro limits are refused.
    #[error("invalid intro limits: {0}")]
    IntroLimits(#[from] IntroLimitsError),
    /// The intro queues could not be opened.
    #[error(transparent)]
    Intro(#[from] IntroWiringError),
    /// The read authorization could not be set up.
    #[error(transparent)]
    ReadAuth(#[from] ReadAuthSetupError),
}

/// What `/pigeon/mailbox/1` is made of: the service for the node, and the intro
/// service that the expiry sweep and the linking code (PS-024) also use.
pub struct MailboxV1Parts {
    /// The service the node answers requests with.
    pub service: MailboxV1Service,
    /// The intro queues behind it.
    pub intro: Arc<IntroService>,
}

/// Builds the service of `/pigeon/mailbox/1`: `Register` under the owner's
/// admission policy (closed unless `--allow-new-mailboxes`), `Get` under the
/// mailbox key, and the intro requests over the intro queues, all over the one
/// challenge book that `--challenge-*` and `--max-challenges*` size.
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
) -> Result<MailboxV1Parts, MailboxV1WiringError> {
    let challenges = Arc::new(ChallengeBook::new(
        config.challenge_limits(),
        clock.clone(),
    )?);
    let intro = IntroWiring {
        data_dir: &config.data_dir,
        limits: config.intro_limits()?,
        directory,
        node_peer_id,
        challenges: challenges.clone(),
        clock: clock.clone(),
    }
    .open()?;
    let reads = MailboxReadAuth::new(store.clone(), challenges, clock.as_ref())?;
    let service = MailboxV1Service::new(
        RegistrationService::new(store.clone(), config.admission_policy()),
        Arc::new(reads),
        store.clone(),
    )
    .serving_intro(intro.clone());
    Ok(MailboxV1Parts { service, intro })
}
