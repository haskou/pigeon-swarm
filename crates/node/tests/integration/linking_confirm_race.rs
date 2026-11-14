// SPDX-License-Identifier: AGPL-3.0-only
//! A temporary queue that ends while the proof of its `ConfirmLinkingIntro`
//! is verified (ADR 0025 section 2.8.3, "The confirm"; the steps in
//! `crates/node/src/intro/service/linking_confirm.rs`). The verify runs with
//! the state lock released, so the binding can go meanwhile; the confirm takes
//! the owner again under the lock and is refused.
//!
//! The verifier is the production one, held at its entry until the test lets
//! it go, and the proof is the real one of `TemporaryIdentity`. The queue is
//! opened by a real publish and ended by the linking expiry, the only close
//! besides the `CloseLinking` handler (PS-615).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::common;
use crate::linking_witness;

use std::{
    sync::{
        Arc, Mutex,
        mpsc::{self, Receiver, Sender},
    },
    thread,
    time::Duration,
};

use common::{intro_node::INTRO_BLOB_BYTES, linking::NoStoredAccounts};
use libp2p::PeerId;
use linking_witness::{START_SECS, Temporary};
use pigeon_crypto::{device_auth::DeviceAuthPublicKey, intro_queue_key::intro_queue_key};
use pigeon_node::{
    challenge::{ChallengeBook, ChallengeLimits},
    connection_gate::SourcePrefix,
    intro::{
        ConfirmOutcome, IntroLimits, IntroPorts, IntroService, IntroSettings, IntroStore,
        PutOutcome, Requester, ReserveOutcome,
        adapters::{
            CryptoIntroConfirmVerifier, CryptoIntroQueueKeys, CryptoIntroReadVerifier,
            CryptoLinkingConfirmVerifier,
        },
        blob_name::intro_blob_name,
        ports::{IntroDevices, IntroPortError, LinkingConfirmVerifier},
    },
    linking::{
        LinkingLimits, LinkingMode, LinkingParts, LinkingService, PublishOutcome, PublishRate,
    },
    mailbox_v1::replay::ReplayWindow,
};
use pigeon_platform::clock::ManualClock;
use pigeon_proto::{
    challenge::ChallengeNonce,
    mailbox_v1::{
        ChallengePurpose, ConfirmLinkingIntro, IntroBlobNames, IntroQueueKey, PutIntro,
        ReserveIntro, limits::ACCOUNT_ID_BYTES,
    },
};

/// The device id of every temporary queue (ADR 0025 section 2.1).
const DEVICE_ID: u8 = 1;

/// How long a test waits for something that must happen: a broken lock
/// discipline shows as a timeout, never as a hung test.
const WAIT: Duration = Duration::from_secs(5);

/// No device has this node as custodian: only a linking binding names a key.
struct NoCustodians;

impl IntroDevices for NoCustodians {
    fn custodian_key(
        &self,
        _account_id: &[u8; ACCOUNT_ID_BYTES],
        _device_id: u8,
    ) -> Result<Option<DeviceAuthPublicKey>, IntroPortError> {
        Ok(None)
    }
}

/// The production confirm verifier, held at its entry until the test lets
/// it go.
struct GatedConfirmVerifier {
    real: CryptoLinkingConfirmVerifier,
    entered: Mutex<Sender<()>>,
    release: Mutex<Receiver<()>>,
}

impl LinkingConfirmVerifier for GatedConfirmVerifier {
    fn verifies(
        &self,
        key: &DeviceAuthPublicKey,
        queue: &IntroQueueKey,
        nonce: &ChallengeNonce,
        names: &IntroBlobNames,
        proof: &[u8; 64],
    ) -> bool {
        self.entered.lock().unwrap().send(()).unwrap();
        // A timeout lets a failed test end instead of hanging; the verdict is
        // the real signature check either way.
        let _ = self
            .release
            .lock()
            .unwrap()
            .recv_timeout(Duration::from_secs(30));
        self.real.verifies(key, queue, nonce, names, proof)
    }
}

/// A node's intro and linking services around a [`GatedConfirmVerifier`].
struct Harness {
    peer: PeerId,
    clock: Arc<ManualClock>,
    book: Arc<ChallengeBook>,
    intro: Arc<IntroService>,
    linking: LinkingService,
    entered: Receiver<()>,
    release: Sender<()>,
}

fn intro_settings() -> IntroSettings {
    IntroSettings {
        budget_bytes: 16 * 1024 * 1024,
        linking_reserve_bytes: 1024 * 1024,
        max_blobs_per_queue: 100,
        prefix_queue_divisor: 4,
        expiry_days: 30,
        requester_per_hour: 60,
        requester_burst: 20,
        target_per_hour: 1_000,
        prefix_per_hour: 1_000,
        prefix_burst: 100,
    }
}

impl Harness {
    fn new() -> Self {
        let peer = PeerId::random();
        let clock = Arc::new(ManualClock::at_unix_secs(START_SECS));
        let limits = ChallengeLimits {
            ttl: Duration::from_secs(30),
            max_outstanding: 100,
            max_per_peer: 100,
        };
        let book = Arc::new(ChallengeBook::new(limits, clock.clone()).unwrap());
        let (entered_sender, entered) = mpsc::channel();
        let (release, release_receiver) = mpsc::channel();
        let confirm_verifier = Arc::new(GatedConfirmVerifier {
            real: CryptoLinkingConfirmVerifier::new(&peer),
            entered: Mutex::new(entered_sender),
            release: Mutex::new(release_receiver),
        });
        let ports = IntroPorts {
            challenges: book.clone(),
            devices: Arc::new(NoCustodians),
            queue_keys: Arc::new(CryptoIntroQueueKeys),
            verifier: Arc::new(CryptoIntroReadVerifier::new(&peer)),
            confirm_verifier,
            intro_confirm_verifier: Arc::new(CryptoIntroConfirmVerifier::new(&peer)),
            clock: clock.clone(),
        };
        let intro = Arc::new(
            IntroService::new(
                IntroLimits::new(intro_settings()).unwrap(),
                IntroStore::open_in_memory().unwrap(),
                ports,
            )
            .unwrap(),
        );
        let linking = LinkingService::new(LinkingParts {
            clock: clock.clone(),
            challenges: book.clone(),
            intro: intro.clone(),
            window: ReplayWindow::default(),
            mode: LinkingMode::Public,
            accounts: Arc::new(NoStoredAccounts),
            limits: LinkingLimits {
                publish_rate: PublishRate::default(),
                linking_reserve_bytes: 4 * 1024 * 1024,
                max_tracked_prefixes: 512,
            },
        });
        Self {
            peer,
            clock,
            book,
            intro,
            linking,
            entered,
            release,
        }
    }

    /// Publishes `temporary`'s bundle and stores one blob in its queue.
    fn publish_with_a_blob(&self, temporary: &Temporary) -> Vec<u8> {
        assert_eq!(
            self.linking
                .publish(&temporary.wire(), Some(SourcePrefix::V4(1))),
            PublishOutcome::Applied
        );
        let writer = Requester {
            prefix: SourcePrefix::V4(2),
            peer: PeerId::random(),
        };
        let reserve = ReserveIntro {
            account_id: temporary.id(),
            device_id: DEVICE_ID,
        };
        let ReserveOutcome::Ticket(ticket) = self.intro.reserve(&reserve, &writer) else {
            panic!("no ticket for the published queue");
        };
        let blob = vec![0x5A; INTRO_BLOB_BYTES];
        let put = PutIntro {
            account_id: temporary.id(),
            device_id: DEVICE_ID,
            ticket,
            blob: blob.clone(),
        };
        assert_eq!(self.intro.put(&put, &writer).unwrap(), PutOutcome::Stored);
        blob
    }

    /// The honest confirm of `blob` by `temporary`, on a fresh intro read
    /// challenge issued to `reader`.
    fn honest_confirm(
        &self,
        temporary: &Temporary,
        reader: &PeerId,
        blob: &[u8],
    ) -> ConfirmLinkingIntro {
        let queue = intro_queue_key(&temporary.id(), DEVICE_ID);
        let nonce = self
            .book
            .issue(ChallengePurpose::IntroRead, queue.as_bytes(), reader)
            .unwrap();
        let names = IntroBlobNames::new(vec![intro_blob_name(blob)]).unwrap();
        let proof = temporary
            .identity
            .sign_linking_confirm(&self.peer.to_bytes(), &nonce, &names)
            .unwrap();
        ConfirmLinkingIntro {
            account_id: temporary.id(),
            names,
            auth_proof: *proof.as_bytes(),
            challenge_nonce: nonce,
        }
    }

    /// Runs `confirm` to the point where the verifier is entered, runs
    /// `meanwhile` on this thread while the verify is held, then lets it
    /// finish.
    fn confirm_while_verifying(
        &self,
        confirm: &ConfirmLinkingIntro,
        reader: &PeerId,
        meanwhile: impl FnOnce(),
    ) -> ConfirmOutcome {
        thread::scope(|scope| {
            // Only the service crosses to the worker: the gate's receiver
            // stays on this thread.
            let intro = &self.intro;
            let running = scope.spawn(move || intro.confirm_linking(confirm, reader));
            self.entered
                .recv_timeout(WAIT)
                .expect("the confirm never reached the verifier");
            meanwhile();
            self.release.send(()).unwrap();
            running.join().unwrap().unwrap()
        })
    }
}

/// Control: with nothing changing during the verify, the same steps confirm.
#[test]
fn a_confirm_whose_queue_stays_open_during_the_verify_is_confirmed() {
    let harness = Harness::new();
    let temporary = Temporary::new();
    let blob = harness.publish_with_a_blob(&temporary);
    let reader = PeerId::random();
    let confirm = harness.honest_confirm(&temporary, &reader, &blob);
    let outcome = harness.confirm_while_verifying(&confirm, &reader, || {});
    assert_eq!(outcome, ConfirmOutcome::Confirmed);
}

#[test]
fn a_queue_that_ends_while_the_confirm_proof_is_verified_is_denied() {
    let harness = Harness::new();
    let temporary = Temporary::new();
    let blob = harness.publish_with_a_blob(&temporary);
    let reader = PeerId::random();
    let confirm = harness.honest_confirm(&temporary, &reader, &blob);
    let outcome = harness.confirm_while_verifying(&confirm, &reader, || {
        // Past the invitation window and the grace of 180 s (ADR 0025 2.6.3).
        harness.clock.advance(Duration::from_secs(181));
        harness.linking.expire_due();
    });
    // The proof was valid for the key that was bound when it was checked.
    assert_eq!(outcome, ConfirmOutcome::Denied);
}
