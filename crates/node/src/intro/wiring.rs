// SPDX-License-Identifier: AGPL-3.0-only
//! Opening the intro queues of a node with the production collaborators:
//! the one function that `main` and the end-to-end tests both call, so a test
//! runs the wiring of the binary and not a lookalike.

use std::{path::Path, sync::Arc};

use libp2p::PeerId;
use pigeon_crypto::clock::Clock;

use super::{
    IntroLimits, IntroPorts, IntroPurgeAlreadyBound, IntroService, IntroSetupError, IntroStore,
    IntroStoreError,
    adapters::{
        CryptoIntroConfirmVerifier, CryptoIntroQueueKeys, CryptoIntroReadVerifier,
        CryptoLinkingConfirmVerifier, StoredIntroDevices,
    },
};
use crate::{challenge::ChallengeBook, directory::DirectoryStores};

/// The file of the intro blobs in the data directory: a database of its own, so
/// the intro budget and the mailbox quota never draw on each other (ADR 0021
/// section 2.7).
pub const INTRO_DB_FILE: &str = "intro.db";

/// Why the intro queues could not be opened. Each variant stops the node.
#[derive(Debug, thiserror::Error)]
pub enum IntroWiringError {
    /// The intro database could not be opened or read.
    #[error("cannot open the intro queues")]
    Store(#[from] IntroStoreError),
    /// The service could not be built (its stand-in read key).
    #[error("cannot start the intro queues")]
    Setup(#[from] IntroSetupError),
    /// The purge hook of the device lists already had an intro half.
    #[error("cannot bind the intro purge")]
    Purge(#[from] IntroPurgeAlreadyBound),
}

/// What the intro queues of a node are made of.
pub struct IntroWiring<'node> {
    /// The data directory: the blobs go to [`INTRO_DB_FILE`] in it.
    pub data_dir: &'node Path,
    /// The validated limits (`Config::intro_limits`).
    pub limits: IntroLimits,
    /// The directory stores: they say which devices this node is the custodian
    /// of, whose key checks a read, and run the purge when a key changes.
    pub directory: &'node DirectoryStores,
    /// This node's identity, which an intro read proof and both intro confirms
    /// are bound to.
    pub node_peer_id: &'node PeerId,
    /// The challenge book of the node: tickets and read challenges live in it.
    pub challenges: Arc<ChallengeBook>,
    /// The time source.
    pub clock: Arc<dyn Clock>,
}

impl IntroWiring<'_> {
    /// Opens the intro database, builds the [`IntroService`] over the real
    /// adapters and adds its queues to the purge hook of the device lists. The
    /// caller hands the service to `MailboxV1Service::serving_intro`, and to the
    /// linking service, which opens and closes the temporary queues.
    ///
    /// # Errors
    /// [`IntroWiringError`] when the database cannot be opened or the purge is
    /// already bound.
    pub fn open(self) -> Result<Arc<IntroService>, IntroWiringError> {
        let store = IntroStore::open(&self.data_dir.join(INTRO_DB_FILE))?;
        let service = Arc::new(IntroService::new(
            self.limits,
            store,
            IntroPorts {
                challenges: self.challenges,
                devices: Arc::new(StoredIntroDevices::new(self.directory.bundles())),
                queue_keys: Arc::new(CryptoIntroQueueKeys),
                verifier: Arc::new(CryptoIntroReadVerifier::new(self.node_peer_id)),
                confirm_verifier: Arc::new(CryptoLinkingConfirmVerifier::new(self.node_peer_id)),
                intro_confirm_verifier: Arc::new(CryptoIntroConfirmVerifier::new(
                    self.node_peer_id,
                )),
                clock: self.clock,
            },
        )?);
        self.directory.bind_intro_purge(service.clone())?;
        Ok(service)
    }
}

#[cfg(test)]
mod error_text_tests {
    use std::error::Error as _;

    use super::*;

    #[test]
    fn each_variant_names_its_own_level_and_leaves_its_cause_to_the_source() {
        let store = IntroStoreError::from(rusqlite::Error::InvalidQuery);
        let setup =
            IntroSetupError::StandInKey(pigeon_crypto::error::CryptoError::InvalidSignature);
        let cases: [(IntroWiringError, &str, String); 3] = [
            (
                IntroWiringError::from(IntroStoreError::from(rusqlite::Error::InvalidQuery)),
                "cannot open the intro queues",
                store.to_string(),
            ),
            (
                IntroWiringError::from(IntroSetupError::StandInKey(
                    pigeon_crypto::error::CryptoError::InvalidSignature,
                )),
                "cannot start the intro queues",
                setup.to_string(),
            ),
            (
                IntroWiringError::from(IntroPurgeAlreadyBound),
                "cannot bind the intro purge",
                IntroPurgeAlreadyBound.to_string(),
            ),
        ];
        for (error, text, cause) in cases {
            assert_eq!(error.to_string(), text);
            assert_eq!(
                error.source().map(ToString::to_string),
                Some(cause),
                "{text}"
            );
        }
    }
}
