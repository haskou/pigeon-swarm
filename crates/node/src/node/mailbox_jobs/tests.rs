// SPDX-License-Identifier: AGPL-3.0-only
//! The job classes of `/pigeon/mailbox/1` (holder SL-HOLD-PS597, cases C6, C7 and
//! the node half of C14): the class of every request, the bounds, the slot that
//! returns only after the loop took the answer, the answer of a panic, and the
//! `Register` rate that runs before the slot. No test measures time: a parked
//! job is held by a channel, and a wait only stops a hang.

use std::{
    num::NonZeroU64,
    sync::mpsc,
    time::{Duration, Instant},
};

use pigeon_proto::{
    challenge::ChallengeNonce,
    mailbox_v1::{
        ChallengeRequest, CloseLinking, ConfirmIntro, ConfirmLinkingIntro, ConfirmMailbox,
        FetchLinkingBundle, Get, IntroBlobName, IntroBlobNames, IntroQueueKey, IntroTicket,
        LinkingBundleBytes, MailboxBlobDigest, MailboxBlobDigests, Put, PutIntro, ReadIntro,
        RegistrationRecord, ReserveIntro, WriteProof,
        limits::{LINKING_BUNDLE_BYTES, SIGNATURE_BYTES},
    },
};

use super::*;
use crate::{
    challenge::{ChallengeBook, ChallengeLimits},
    logging::{subscriber, test_support::Capture},
    mailbox_v1::{
        WriteParts, WriteService,
        replay::{MemoryConfirmState, ReplayWindow},
    },
    read_auth::MailboxReadAuth,
    registration::{AdmissionPolicy, RegistrationService, rate::RegisterRate},
    registry::{MemoryMailboxRegistry, tests::Owner},
    store::{MemoryMailboxStore, StoreLimits},
};
use pigeon_platform::clock::ManualClock;

/// The longest the test waits for an answer that must come at once. The wait
/// ends when the answer arrives, so this only stops a hang.
const HANG_GUARD: Duration = Duration::from_secs(30);

/// A bound small enough to fill in a test.
const BOUND: usize = 3;

fn limits() -> MailboxJobLimits {
    MailboxJobLimits::new(
        u32::try_from(BOUND).unwrap(),
        u32::try_from(BOUND).unwrap(),
        u32::try_from(BOUND).unwrap(),
    )
    .unwrap()
}

fn limiter(burst: u32) -> RegisterLimiter {
    RegisterLimiter::new(RegisterRate::new(burst, 60).unwrap(), 16)
}

fn jobs(register_burst: u32) -> MailboxJobs<()> {
    MailboxJobs::none(&limits(), limiter(register_burst))
}

/// A real mailbox service over in-memory stores that admits new mailboxes.
fn service() -> MailboxV1Service {
    let registry = Arc::new(MemoryMailboxRegistry::new());
    let store = Arc::new(MemoryMailboxStore::new(StoreLimits {
        max_total_bytes: 1000,
        max_blobs_per_mailbox: 10,
        mailbox_slots: None,
    }));
    let clock = Arc::new(ManualClock::at_unix_secs(1_800_000_000));
    let challenges = Arc::new(
        ChallengeBook::new(
            ChallengeLimits {
                ttl: Duration::from_secs(30),
                max_outstanding: 16,
                max_per_peer: 8,
            },
            clock.clone(),
        )
        .unwrap(),
    );
    let reads = MailboxReadAuth::new(registry.clone(), challenges).unwrap();
    let writes = WriteService::new(WriteParts {
        registry: registry.clone(),
        store: store.clone(),
        confirms: Arc::new(MemoryConfirmState::new()),
        clock,
        window: ReplayWindow::default(),
    })
    .unwrap();
    MailboxV1Service::new(
        RegistrationService::new(
            registry,
            AdmissionPolicy::Open {
                max_mailboxes: NonZeroU64::new(1000).unwrap(),
            },
        ),
        Arc::new(reads),
        writes,
        store,
    )
}

fn caller(source: Option<SourcePrefix>) -> Caller {
    Caller {
        local: PeerId::random(),
        remote: PeerId::random(),
        source,
        replica_treatment: false,
    }
}

fn prefix(n: u32) -> SourcePrefix {
    SourcePrefix::V4(n)
}

/// A real signed `Register` for a fresh mailbox.
fn register_request() -> Request {
    let record = Owner::new().record(1);
    Request::Register(RegistrationRecord {
        mailbox_public_key: record.mailbox_public_key().serialize(),
        version: record.version(),
        write_public_key: record.write_public_key().serialize(),
        signature: *record.signature().as_bytes(),
    })
}

/// Every request kind that changes (or may change) a stored row, with the class
/// the rule gives it: `Register` and the writes.
fn register_and_write_cases() -> Vec<(&'static str, Request, JobClass)> {
    let id = Owner::new().id();
    let account = [7_u8; 32];
    let nonce = ChallengeNonce::new([3; 32]);
    let proof = [0_u8; SIGNATURE_BYTES];
    vec![
        ("Register", register_request(), JobClass::Register),
        (
            "Put",
            Request::Put(Put {
                mailbox_id: id,
                blob: vec![1],
                replica: false,
                proof: WriteProof {
                    timestamp_ms: 1,
                    signature: proof,
                },
            }),
            JobClass::Write,
        ),
        (
            "PutIntro",
            Request::PutIntro(PutIntro {
                account_id: account,
                device_id: 1,
                ticket: IntroTicket::new([9; 32]),
                blob: vec![1],
            }),
            JobClass::Write,
        ),
        (
            "ReadIntro (its expiry deletes rows)",
            Request::ReadIntro(ReadIntro {
                account_id: account,
                device_id: 1,
                auth_proof: proof,
                challenge_nonce: nonce,
            }),
            JobClass::Write,
        ),
        (
            "PublishLinkingBundle",
            Request::PublishLinkingBundle(LinkingBundleBytes::new([0; LINKING_BUNDLE_BYTES])),
            JobClass::Write,
        ),
        (
            "CloseLinking",
            Request::CloseLinking(CloseLinking {
                account_id: account,
                auth_proof: proof,
                challenge_nonce: nonce,
            }),
            JobClass::Write,
        ),
        (
            "ConfirmLinkingIntro",
            Request::ConfirmLinkingIntro(ConfirmLinkingIntro {
                account_id: account,
                names: IntroBlobNames::new(vec![IntroBlobName::new([1; 32])]).unwrap(),
                auth_proof: proof,
                challenge_nonce: nonce,
            }),
            JobClass::Write,
        ),
        (
            "ConfirmMailbox (its handler deletes rows)",
            Request::ConfirmMailbox(ConfirmMailbox {
                mailbox_id: id,
                confirm_ts_ms: 1,
                digests: MailboxBlobDigests::new(vec![MailboxBlobDigest::new([1; 32])]).unwrap(),
                signature: proof,
            }),
            JobClass::Write,
        ),
        (
            "ConfirmIntro (its handler deletes rows)",
            Request::ConfirmIntro(ConfirmIntro {
                account_id: account,
                device_id: 1,
                names: IntroBlobNames::new(vec![IntroBlobName::new([1; 32])]).unwrap(),
                auth_proof: proof,
                challenge_nonce: nonce,
            }),
            JobClass::Write,
        ),
    ]
}

/// Every request kind that only reads, with the class the rule gives it. The
/// challenge for the close of a linking queue is not built here: the surface
/// guard (E7) lets only the reviewed handlers name that purpose, and
/// `Request::Challenge(_)` gives every purpose the same class.
fn read_cases() -> Vec<(&'static str, Request, JobClass)> {
    let id = Owner::new().id();
    let account = [7_u8; 32];
    let nonce = ChallengeNonce::new([3; 32]);
    let proof = [0_u8; SIGNATURE_BYTES];
    let queue = IntroQueueKey::new([5; 32]);
    vec![
        (
            "Get",
            Request::Get(Get {
                mailbox_id: id,
                auth_proof: proof,
                challenge_nonce: nonce,
            }),
            JobClass::Read,
        ),
        (
            "ReserveIntro",
            Request::ReserveIntro(ReserveIntro {
                account_id: account,
                device_id: 1,
            }),
            JobClass::Read,
        ),
        (
            "FetchLinkingBundle",
            Request::FetchLinkingBundle(FetchLinkingBundle {
                account_id: account,
            }),
            JobClass::Read,
        ),
        (
            "Challenge, mailbox read",
            Request::Challenge(ChallengeRequest::MailboxRead(id)),
            JobClass::Read,
        ),
        (
            "Challenge, intro read",
            Request::Challenge(ChallengeRequest::IntroRead(queue)),
            JobClass::Read,
        ),
    ]
}

#[test]
fn every_request_has_the_class_of_the_rule_that_a_request_which_may_change_a_row_is_a_write() {
    for (name, request, class) in register_and_write_cases().into_iter().chain(read_cases()) {
        assert_eq!(JobClass::of(&request), class, "{name}");
    }
}

#[test]
fn a_job_over_the_bound_is_dropped_before_any_task_starts() {
    for class in [JobClass::Register, JobClass::Write, JobClass::Read] {
        for taken in [BOUND - 1, BOUND, BOUND + 1] {
            let slots = JobSlots::new(&limits());
            let held: Vec<_> = (0..taken).map(|_| slots.try_take(class)).collect();
            let granted = held.iter().filter(|slot| slot.is_some()).count();
            // J - 1 and J slots are all granted; the one past J is not, and the
            // refusal is made by this call alone: no task or thread is involved.
            assert_eq!(granted, taken.min(BOUND), "{class:?}, {taken} requests");
            assert_eq!(
                held.last().is_some_and(Option::is_none),
                taken > BOUND,
                "{class:?}, {taken} requests"
            );
        }
    }
}

#[test]
fn each_class_is_served_while_the_other_two_are_full() {
    let classes = [JobClass::Register, JobClass::Write, JobClass::Read];
    for full in classes {
        let slots = JobSlots::new(&limits());
        let _held: Vec<_> = (0..BOUND).map(|_| slots.try_take(full).unwrap()).collect();
        assert!(slots.try_take(full).is_none(), "{full:?} is full");
        for other in classes.into_iter().filter(|class| *class != full) {
            assert!(
                slots.try_take(other).is_some(),
                "{other:?} while {full:?} is full"
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_get_and_a_put_are_answered_while_every_register_slot_is_parked_on_a_real_thread() {
    let mut jobs = jobs(64);
    let mut releases = Vec::new();
    for _ in 0..BOUND {
        let slot = jobs.slots.try_take(JobClass::Register).unwrap();
        let (release, parked) = mpsc::channel::<()>();
        releases.push(release);
        // A `Register` that waits on a real blocking thread, as one waits for
        // its signature check or for the database writer.
        jobs.spawn(slot, (), move || {
            let _ = parked.recv();
            Response::Register
        });
    }
    assert!(jobs.slots.try_take(JobClass::Register).is_none());

    // A `Get` (read class) and a `Put` (write class) are answered. Their
    // closures stand for the handlers; the proof that verification never holds
    // the store mutex is the sqlite registry test
    // `a_bad_signature_is_refused_while_the_store_mutex_is_held`.
    let read_slot = jobs.slots.try_take(JobClass::Read).unwrap();
    jobs.spawn(read_slot, (), || Response::Get { blobs: Vec::new() });
    let write_slot = jobs.slots.try_take(JobClass::Write).unwrap();
    jobs.spawn(write_slot, (), || Response::Put);

    let mut answers = Vec::new();
    for _ in 0..2 {
        let finished = tokio::time::timeout(HANG_GUARD, jobs.next_finished())
            .await
            .expect("an answer waited behind the parked Register jobs")
            .unwrap();
        answers.push(finished.response);
    }
    assert!(answers.contains(&Response::Put), "{answers:?}");
    assert!(
        answers.contains(&Response::Get { blobs: Vec::new() }),
        "{answers:?}"
    );
    // Unpark the `Register` jobs and let them end, so that nothing outlives the test.
    drop(releases);
    for _ in 0..BOUND {
        let finished = jobs.next_finished().await.unwrap();
        assert_eq!(finished.response, Response::Register);
    }
}

#[tokio::test]
async fn a_job_slot_returns_when_the_loop_took_the_answer() {
    let mut jobs = jobs(64);
    let slot = jobs.slots.try_take(JobClass::Write).unwrap();
    jobs.spawn(slot, (), || Response::Put);
    let finished = jobs.next_finished().await.unwrap();
    // The work is over and its answer is here, but the loop has not sent it:
    // the slot is still out.
    assert_eq!(jobs.slots.write.available_permits(), BOUND - 1);
    drop(finished);
    assert_eq!(jobs.slots.write.available_permits(), BOUND);
}

#[tokio::test]
async fn a_job_that_panics_is_answered_internal_and_gives_its_slot_back() {
    let mut jobs = jobs(64);
    let slot = jobs.slots.try_take(JobClass::Read).unwrap();
    jobs.spawn(slot, (), || panic!("a store broke an invariant"));
    let finished = jobs.next_finished().await.unwrap();
    assert_eq!(
        finished.response,
        Response::Error(ErrorCode::Internal),
        "a panic is answered, not dropped"
    );
    drop(finished);
    assert_eq!(jobs.slots.read.available_permits(), BOUND);
}

#[tokio::test]
async fn a_register_over_the_rate_of_its_prefix_takes_no_slot_and_spawns_nothing() {
    let mut jobs = jobs(1);
    jobs.serve(service());
    let now = Instant::now();
    jobs.start(caller(Some(prefix(1))), register_request(), (), now);
    assert_eq!(jobs.slots.register.available_permits(), BOUND - 1);
    // The burst of the prefix is one: the second is dropped on the loop, before
    // any slot, thread or signature check.
    jobs.start(caller(Some(prefix(1))), register_request(), (), now);
    assert_eq!(
        jobs.slots.register.available_permits(),
        BOUND - 1,
        "the dropped Register took a slot"
    );
    // Another prefix has its own bucket.
    jobs.start(caller(Some(prefix(2))), register_request(), (), now);
    assert_eq!(jobs.slots.register.available_permits(), BOUND - 2);

    let mut answers = 0;
    for _ in 0..2 {
        let finished = tokio::time::timeout(HANG_GUARD, jobs.next_finished())
            .await
            .expect("an admitted Register was not answered")
            .unwrap();
        assert_eq!(finished.response, Response::Register);
        answers += 1;
    }
    assert_eq!(answers, 2, "exactly the two admitted requests ran");
}

/// A `Register` whose signature covers other fields: a real signature that does
/// not verify.
fn forged_register_request() -> Request {
    let owner = Owner::new();
    let record = owner.record(1);
    let other = owner.record(2);
    Request::Register(RegistrationRecord {
        mailbox_public_key: record.mailbox_public_key().serialize(),
        version: record.version(),
        write_public_key: record.write_public_key().serialize(),
        signature: *other.signature().as_bytes(),
    })
}

#[tokio::test]
async fn a_register_with_a_bad_signature_is_charged_like_any_other() {
    let mut jobs = jobs(1);
    jobs.serve(service());
    let now = Instant::now();
    jobs.start(caller(Some(prefix(1))), forged_register_request(), (), now);
    jobs.start(caller(Some(prefix(1))), register_request(), (), now);
    assert_eq!(
        jobs.slots.register.available_permits(),
        BOUND - 1,
        "the forged Register spent the burst of its prefix"
    );
    assert_eq!(jobs.drops.counts(), (1, 0));
}

#[tokio::test]
async fn a_source_less_register_shares_one_key() {
    let mut jobs = jobs(1);
    jobs.serve(service());
    let now = Instant::now();
    jobs.start(caller(None), register_request(), (), now);
    jobs.start(caller(None), register_request(), (), now);
    assert_eq!(
        jobs.slots.register.available_permits(),
        BOUND - 1,
        "a connection with no source prefix is one key"
    );
}

#[tokio::test]
async fn a_request_that_is_not_a_register_is_not_charged_to_the_register_rate() {
    let mut jobs = jobs(1);
    jobs.serve(service());
    let now = Instant::now();
    let owner = Owner::new();
    for _ in 0..3 {
        jobs.start(
            caller(Some(prefix(1))),
            Request::Challenge(ChallengeRequest::MailboxRead(owner.id())),
            (),
            now,
        );
    }
    assert_eq!(jobs.slots.read.available_permits(), 0);
    assert_eq!(jobs.register_limiter.tracked_prefixes(), 0);
}

#[tokio::test]
async fn a_node_that_serves_no_mailbox_charges_nothing_and_takes_no_slot() {
    let mut jobs = jobs(1);
    jobs.start(
        caller(Some(prefix(1))),
        register_request(),
        (),
        Instant::now(),
    );
    assert_eq!(jobs.slots.register.available_permits(), BOUND);
    assert_eq!(jobs.register_limiter.tracked_prefixes(), 0);
}

/// `on_mailbox_v1_event` answers a request the codec refused `INVALID` only when
/// the node serves `/pigeon/mailbox/1`; a node without a service ends the stream
/// with no bytes, so it says nothing about the protocol it does not run.
#[test]
fn a_node_serves_the_mailbox_protocol_exactly_when_it_has_a_service() {
    let mut jobs = jobs(1);
    assert!(!jobs.serves(), "a node with no service serves nothing");
    jobs.serve(service());
    assert!(jobs.serves(), "a node with a service serves the protocol");
}

/// The rate of the prefix is checked and charged before the slot is taken, so a
/// `Register` that finds its class full still paid its token: a flood that the
/// class bound turns away cannot also keep the bucket of its prefix full.
#[tokio::test]
async fn a_register_that_finds_its_class_full_is_still_charged_to_its_prefix() {
    let mut jobs = jobs(1);
    jobs.serve(service());
    let _held: Vec<_> = (0..BOUND)
        .map(|_| jobs.slots.try_take(JobClass::Register).unwrap())
        .collect();
    let now = Instant::now();
    // The burst of the prefix is one: this request spends it and finds no slot.
    jobs.start(caller(Some(prefix(1))), register_request(), (), now);
    assert_eq!(jobs.drops.counts(), (0, 1), "dropped for the full class");
    // The next one finds the bucket empty before it looks for a slot.
    jobs.start(caller(Some(prefix(1))), register_request(), (), now);
    assert_eq!(jobs.drops.counts(), (1, 1), "dropped for the rate");
}

#[tokio::test]
async fn a_request_that_finds_its_class_full_is_dropped_unanswered() {
    let mut jobs = jobs(64);
    jobs.serve(service());
    let _held: Vec<_> = (0..BOUND)
        .map(|_| jobs.slots.try_take(JobClass::Read).unwrap())
        .collect();
    let owner = Owner::new();
    jobs.start(
        caller(Some(prefix(1))),
        Request::Challenge(ChallengeRequest::MailboxRead(owner.id())),
        (),
        Instant::now(),
    );
    assert_eq!(jobs.slots.read.available_permits(), 0);
    assert_eq!(jobs.drops.counts(), (0, 1));
}

#[tokio::test]
async fn the_drops_are_counted_in_one_summary_line_and_never_in_a_line_of_their_own() {
    let mut jobs = jobs(1);
    jobs.serve(service());
    let now = Instant::now();
    jobs.start(caller(Some(prefix(1))), register_request(), (), now);
    let capture = Capture::default();
    // `trace` shows every level: a drop must write nothing at all.
    tracing::subscriber::with_default(subscriber(capture.clone(), Some("trace")), || {
        for _ in 0..500 {
            jobs.start(caller(Some(prefix(1))), register_request(), (), now);
        }
    });
    assert_eq!(capture.text(), "", "a drop wrote a line of its own");
    tracing::subscriber::with_default(subscriber(capture.clone(), Some("info")), || {
        jobs.flush_summary();
        // A second flush has nothing left to write.
        jobs.flush_summary();
    });
    let output = capture.text();
    assert_eq!(output.lines().count(), 1, "{output}");
    assert!(output.contains("mailbox/1"), "{output}");
    assert!(output.contains("register_over_rate=500"), "{output}");
    assert!(output.contains("job_class_full=0"), "{output}");
}

#[tokio::test]
async fn the_sweep_drops_the_register_buckets_that_are_full_again() {
    let mut jobs = jobs(64);
    jobs.serve(service());
    let now = Instant::now();
    jobs.start(caller(Some(prefix(1))), register_request(), (), now);
    assert_eq!(jobs.register_limiter.tracked_prefixes(), 1);
    jobs.sweep(now + Duration::from_secs(60));
    assert_eq!(jobs.register_limiter.tracked_prefixes(), 0);
}
