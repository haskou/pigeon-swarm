// SPDX-License-Identifier: AGPL-3.0-only
//! Interleavings under real threads: step 13 of `PublishLinkingBundle` and a temporary queue that
//! ends while the proof of its `ConfirmLinkingIntro` is verified.
//!
//! Sections, in order: `races`, `confirm_race`.

use crate::common;

use common::{
    intro_node::{INTRO_BLOB_BYTES, IntroNode, denied},
    linking::{
        Invitation, NoStoredAccounts, START_SECS, Temporary, advance_ms, deliver_from,
        linking_service, now_ms, read,
    },
};
use libp2p::PeerId;
use pigeon_crypto::{device_auth::DeviceAuthPublicKey, intro_queue_key::intro_queue_key};
use pigeon_node::{
    challenge::{ChallengeBook, ChallengeLimits},
    connection_gate::{SourceKeys, SourcePrefix},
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
        StoredAccounts, StoredAccountsError,
    },
    mailbox_v1::replay::ReplayWindow,
};
use pigeon_platform::clock::ManualClock;
use pigeon_proto::{
    challenge::ChallengeNonce,
    mailbox_v1::{
        ChallengePurpose, ConfirmLinkingIntro, IntroBlobNames, IntroQueueKey, LinkingBundleBytes,
        PutIntro, ReserveIntro, Response, limits::ACCOUNT_ID_BYTES,
    },
};
use std::{
    sync::{
        Arc, Barrier, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, Sender},
    },
    thread,
    time::Duration,
};

// ----------------------------------------------------------------------
// Section `races`
//
// Step 13 of `PublishLinkingBundle` under real threads, tests first (ADR
// 0025 §2.6.1 step 13, planted bug D6).
//
// Steps 9 to 11 read the registry and step 13 reads it again under the lock: a
// publish that passed the reads while another one committed must not store a
// second entry, a second binding or a place past a cap. Two threads are held
// at the stored-account lookup of step 10, which both reach after the reads of
// step 9 and before any commit, and released together by a [`Barrier`], so no
// sleep decides the interleaving. What each outcome must be does not depend on
// which thread wins; the winner is read from the answers.
//
// The service is built by hand over the real intro queues of an [`IntroNode`];
// every bundle is signed by a real `TemporaryIdentity`.
// ----------------------------------------------------------------------

/// The stored-account lookup of step 10 that holds the first caller until the
/// second one arrives, while it is armed.
struct MeetAtStepTen {
    armed: AtomicBool,
    barrier: Barrier,
}

impl MeetAtStepTen {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            armed: AtomicBool::new(false),
            barrier: Barrier::new(2),
        })
    }
}

impl StoredAccounts for MeetAtStepTen {
    fn has_identity_doc(
        &self,
        _account_id: &[u8; ACCOUNT_ID_BYTES],
    ) -> Result<bool, StoredAccountsError> {
        if self.armed.load(Ordering::SeqCst) {
            self.barrier.wait();
        }
        Ok(false)
    }
}

/// A node, a service over its intro queues and the meeting point of step 10.
/// The rate is lifted to its ceiling so that no race is refused for a token.
struct Rig {
    node: IntroNode,
    service: LinkingService,
    meeting: Arc<MeetAtStepTen>,
}

impl Rig {
    fn new(linking_reserve_bytes: u64) -> Self {
        // The intro queues get the same reserve, which the earmark reads.
        let node = IntroNode::new(&[
            "--intro-linking-reserve-bytes",
            &linking_reserve_bytes.to_string(),
        ]);
        let meeting = MeetAtStepTen::new();
        let service = linking_service(
            &node,
            meeting.clone(),
            LinkingLimits {
                publish_rate: PublishRate::new(60, 20).unwrap(),
                linking_reserve_bytes,
                max_tracked_prefixes: 512,
            },
        );
        Self {
            node,
            service,
            meeting,
        }
    }

    fn publish(&self, bytes: &[u8], prefix: u32) -> PublishOutcome {
        let bundle = LinkingBundleBytes::new(bytes.try_into().unwrap());
        self.service.publish(
            &bundle,
            Some(SourceKeys::single_level(SourcePrefix::V4(prefix))),
        )
    }

    /// Two publishes that both pass steps 9 to 11 before either commits.
    fn race(&self, first: (&[u8], u32), second: (&[u8], u32)) -> [PublishOutcome; 2] {
        self.meeting.armed.store(true, Ordering::SeqCst);
        let answers = thread::scope(|scope| {
            let one = scope.spawn(|| self.publish(first.0, first.1));
            let two = scope.spawn(|| self.publish(second.0, second.1));
            [one.join().unwrap(), two.join().unwrap()]
        });
        self.meeting.armed.store(false, Ordering::SeqCst);
        answers
    }

    /// How many more live bundles `prefix` can take, up to `most`.
    fn free_slots(&self, prefix: u32, most: usize) -> usize {
        (0..most)
            .take_while(|_| {
                let invitation = Invitation::now(&self.node);
                self.publish(invitation.bytes(), prefix) == PublishOutcome::Applied
            })
            .count()
    }

    fn fetched(&self, invitation: &Invitation) -> Option<Vec<u8>> {
        self.service
            .fetch(&invitation.temporary_id())
            .map(|bundle| bundle.as_bytes().to_vec())
    }
}

const ONE: u32 = 101;
const TWO: u32 = 102;

fn count(answers: &[PublishOutcome; 2], wanted: PublishOutcome) -> usize {
    answers.iter().filter(|answer| **answer == wanted).count()
}

#[test]
fn two_threads_publishing_the_same_id_with_other_bytes_give_one_binding_and_one_denied() {
    let rig = Rig::new(4 * 1024 * 1024);
    let invitation = Invitation::now(&rig.node);
    let other = invitation.resigned_at(now_ms(&rig.node) + 1);
    assert_ne!(&other, invitation.bytes());

    let answers = rig.race((invitation.bytes(), ONE), (&other, TWO));

    assert_eq!(count(&answers, PublishOutcome::Applied), 1, "{answers:?}");
    assert_eq!(count(&answers, PublishOutcome::Denied), 1, "{answers:?}");
    // The bytes that stay are the winner's, whole.
    let winner_bytes: &[u8] = if answers[0] == PublishOutcome::Applied {
        invitation.bytes()
    } else {
        &other
    };
    assert_eq!(rig.fetched(&invitation).as_deref(), Some(winner_bytes));
    // One binding: the queue answers its temporary key.
    assert_eq!(common::linking::blobs_of(&read(&rig.node, &invitation)), 0);
    // One count: the winner's prefix holds one bundle and the loser's none.
    let (winner, loser) = if answers[0] == PublishOutcome::Applied {
        (ONE, TWO)
    } else {
        (TWO, ONE)
    };
    assert_eq!(rig.free_slots(winner, 5), 1, "the winner's prefix holds 1");
    assert_eq!(rig.free_slots(loser, 5), 2, "the loser's prefix holds 0");
}

#[test]
fn two_threads_publishing_the_same_bytes_give_one_entry_and_a_count_of_one() {
    let rig = Rig::new(4 * 1024 * 1024);
    let invitation = Invitation::now(&rig.node);

    let answers = rig.race((invitation.bytes(), ONE), (invitation.bytes(), ONE));

    assert_eq!(count(&answers, PublishOutcome::Applied), 2, "{answers:?}");
    assert_eq!(
        rig.fetched(&invitation).as_deref(),
        Some(invitation.bytes().as_slice())
    );
    assert_eq!(
        rig.free_slots(ONE, 5),
        1,
        "one entry holds one place of the prefix, not two"
    );
}

#[test]
fn the_last_slot_of_a_prefix_raced_gives_one_stored_and_one_quota_exceeded() {
    let rig = Rig::new(4 * 1024 * 1024);
    let held = Invitation::now(&rig.node);
    assert_eq!(rig.publish(held.bytes(), ONE), PublishOutcome::Applied);
    let (left, right) = (Invitation::now(&rig.node), Invitation::now(&rig.node));

    let answers = rig.race((left.bytes(), ONE), (right.bytes(), ONE));

    assert_eq!(count(&answers, PublishOutcome::Applied), 1, "{answers:?}");
    assert_eq!(
        count(&answers, PublishOutcome::QuotaExceeded),
        1,
        "{answers:?}"
    );
    let (stored, refused) = if answers[0] == PublishOutcome::Applied {
        (&left, &right)
    } else {
        (&right, &left)
    };
    assert!(rig.fetched(stored).is_some(), "the stored one is served");
    assert_eq!(rig.fetched(refused), None, "the refused one is not");
    assert_eq!(read(&rig.node, refused), denied(), "and binds nothing");
    assert_eq!(rig.free_slots(ONE, 5), 0, "the prefix holds exactly two");
}

#[test]
fn the_last_global_place_raced_gives_one_stored_and_one_quota_exceeded() {
    // The 1 MiB reserve floor admits four live bundles.
    let rig = Rig::new(1024 * 1024);
    for prefix in 200..203 {
        let invitation = Invitation::now(&rig.node);
        assert_eq!(
            rig.publish(invitation.bytes(), prefix),
            PublishOutcome::Applied
        );
    }
    let (left, right) = (Invitation::now(&rig.node), Invitation::now(&rig.node));

    let answers = rig.race((left.bytes(), ONE), (right.bytes(), TWO));

    assert_eq!(count(&answers, PublishOutcome::Applied), 1, "{answers:?}");
    assert_eq!(
        count(&answers, PublishOutcome::QuotaExceeded),
        1,
        "{answers:?}"
    );
    let refused = if answers[0] == PublishOutcome::Applied {
        &right
    } else {
        &left
    };
    assert_eq!(rig.fetched(refused), None);
    assert_eq!(read(&rig.node, refused), denied());
    // The node holds four and no fifth is admitted, whichever prefix asks.
    let fifth = Invitation::now(&rig.node);
    assert_eq!(
        rig.publish(fifth.bytes(), 300),
        PublishOutcome::QuotaExceeded
    );
}

#[test]
fn a_race_that_ends_in_a_refusal_frees_nothing_a_grace_end_would_free_twice() {
    // After the race the winner expires like any invitation: one place back,
    // not two (a count that was raised twice would be lowered once).
    let rig = Rig::new(4 * 1024 * 1024);
    let invitation = Invitation::now(&rig.node);
    let other = invitation.resigned_at(now_ms(&rig.node) + 1);
    let _ = rig.race((invitation.bytes(), ONE), (&other, ONE));
    advance_ms(&rig.node, common::linking::LIFETIME_MS);
    assert_eq!(rig.free_slots(ONE, 5), 2);
}

#[test]
fn the_last_earmark_of_the_reserve_raced_gives_one_stored_and_one_quota_exceeded() {
    // Reserve 1 MiB: two live invitations earmark 512 KiB and a second blob in
    // the first queue takes 256 KiB more, so room for exactly one earmark is
    // left while the count (2 of 4) refuses nothing. Both publishes pass step
    // 11; the earmark of step 13 admits one. The refused entry is taken back
    // whole: no binding, no place of its prefix.
    let rig = Rig::new(1024 * 1024);
    let first = Invitation::now(&rig.node);
    let second = Invitation::now(&rig.node);
    assert_eq!(rig.publish(first.bytes(), 200), PublishOutcome::Applied);
    assert_eq!(rig.publish(second.bytes(), 201), PublishOutcome::Applied);
    for writer in [210, 211] {
        let blob = vec![0xA5; 256 * 1024];
        assert_eq!(
            deliver_from(&rig.node, &first.temporary_id(), writer, blob),
            Response::PutIntro
        );
    }
    let (left, right) = (Invitation::now(&rig.node), Invitation::now(&rig.node));

    let answers = rig.race((left.bytes(), ONE), (right.bytes(), TWO));

    assert_eq!(count(&answers, PublishOutcome::Applied), 1, "{answers:?}");
    assert_eq!(
        count(&answers, PublishOutcome::QuotaExceeded),
        1,
        "{answers:?}"
    );
    let (stored, refused, refused_prefix) = if answers[0] == PublishOutcome::Applied {
        (&left, &right, TWO)
    } else {
        (&right, &left, ONE)
    };
    assert!(rig.fetched(stored).is_some());
    assert_eq!(rig.fetched(refused), None);
    assert_eq!(read(&rig.node, refused), denied(), "and binds nothing");
    assert_eq!(rig.service.live_invitations(), 3);
    assert_eq!(
        rig.free_slots(refused_prefix, 5),
        0,
        "the reserve is full, and the refused prefix holds no place"
    );
    // The refused invitation left no earmark behind: when every invitation has
    // ended, the whole reserve is free and the prefix publishes again.
    advance_ms(&rig.node, common::linking::LIFETIME_MS);
    assert_eq!(rig.free_slots(refused_prefix, 5), 2);
}

// ----------------------------------------------------------------------
// Section `confirm_race`
//
// A temporary queue that ends while the proof of its `ConfirmLinkingIntro`
// is verified (ADR 0025 section 2.8.3, "The confirm"; the steps in
// `crates/node/src/intro/service/linking_confirm.rs`). The verify runs with
// the state lock released, so the binding can go meanwhile; the confirm takes
// the owner again under the lock and is refused.
//
// The verifier is the production one, held at its entry until the test lets
// it go, and the proof is the real one of `TemporaryIdentity`. The queue is
// opened by a real publish and ended by the linking expiry, the only close
// besides the `CloseLinking` handler.
// ----------------------------------------------------------------------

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
            max_per_prefix: 100,
            prefixes: pigeon_node::connection_gate::PrefixLengths::new(32, 56).unwrap(),
        };
        let book = Arc::new(
            ChallengeBook::new(limits, clock.clone(), crate::common::test_nonce_source()).unwrap(),
        );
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
            self.linking.publish(
                &temporary.wire(),
                Some(SourceKeys::single_level(SourcePrefix::V4(1)))
            ),
            PublishOutcome::Applied
        );
        let writer = Requester {
            source: SourceKeys::single_level(SourcePrefix::V4(2)),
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
            .issue(
                ChallengePurpose::IntroRead,
                queue.as_bytes(),
                &crate::common::asker(reader),
            )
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
