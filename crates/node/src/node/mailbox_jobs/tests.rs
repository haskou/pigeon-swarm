// SPDX-License-Identifier: AGPL-3.0-only
//! The job classes of `/pigeon/mailbox/1` (ADR 0021 section 2.3): the class of every request,
//! the bounds, the slot that returns only after the loop took the answer, the answer of a
//! panic, the `Register` rate that runs before the slot, and the confirm share of the write
//! class. No test measures time: a parked job is held by a channel or by the store mutex, and a
//! wait only stops a hang.

use std::{
    num::NonZeroU64,
    sync::mpsc,
    time::{Duration, Instant},
};

use libp2p::futures::FutureExt as _;
use pigeon_proto::{
    challenge::ChallengeNonce,
    mailbox_v1::{
        ChallengeRequest, CloseLinking, ConfirmIntro, ConfirmLinkingIntro, ConfirmMailbox,
        FetchLinkingBundle, Get, IntroBlobName, IntroBlobNames, IntroQueueKey, IntroTicket,
        LinkingBundleBytes, MailboxBlobDigest, MailboxBlobDigests, Put, PutIntro, ReadIntro,
        Register, RegistrationRecord, ReserveIntro, WriteProof,
        limits::{LINKING_BUNDLE_BYTES, SIGNATURE_BYTES},
    },
};

mod floor_tests;

use super::*;
use crate::connection_gate::SourcePrefix;
use crate::nonce_source::tests::test_source;
use crate::{
    challenge::{ChallengeBook, ChallengeLimits},
    logging::{subscriber, test_support::Capture},
    mailbox_v1::{
        WriteParts, WriteService,
        replay::{MemoryConfirmState, ReplayWindow},
    },
    read_auth::MailboxReadAuth,
    registration::RegistrationService,
    registry::{
        AdmissionPolicy, MailboxRegistry as _, MemoryMailboxRegistry,
        rate::RegisterRate,
        tests::{Owner, open},
    },
    store::{MailboxStore as _, MemoryMailboxStore, SqliteMailboxStore, StoreLimits},
};
use pigeon_platform::clock::ManualClock;

/// The longest the test waits for an answer that must come at once. The wait
/// ends when the answer arrives, so this only stops a hang.
const HANG_GUARD: Duration = Duration::from_secs(30);

/// The next answer of `jobs`. One that never comes fails the test by the real clock, and a
/// clock that the test steps stands still meanwhile.
async fn next_answer(jobs: &mut MailboxJobs<()>, what: &str) -> Finished<()> {
    let guard = Instant::now() + HANG_GUARD;
    loop {
        if let Some(finished) = jobs.next_finished().now_or_never() {
            return finished.unwrap();
        }
        assert!(Instant::now() < guard, "hang guard: {what}");
        tokio::task::yield_now().await;
    }
}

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

/// The default byte budgets: no test of the classes comes near them.
fn budgets() -> MailboxBudgets {
    MailboxBudgets::new(128, 128).unwrap()
}

/// A reserve of the response budget for an answer that is small, for the tests
/// that spawn a job by hand.
fn hold(jobs: &MailboxJobs<()>) -> ResponseHold {
    jobs.responses
        .try_reserve(None, &register_request())
        .unwrap()
}

fn limiter(burst: u32) -> RegisterLimiter {
    RegisterLimiter::new(RegisterRate::new(burst, 60).unwrap(), 16)
}

fn jobs(register_burst: u32) -> MailboxJobs<()> {
    MailboxJobs::none(&limits(), &budgets(), limiter(register_burst))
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
                max_per_prefix: 8,
                prefixes: crate::challenge::test_prefixes(56),
            },
            clock.clone(),
            test_source(),
        )
        .unwrap(),
    );
    let reads = MailboxReadAuth::new(registry.clone(), challenges).unwrap();
    let writes = WriteService::new(WriteParts {
        registry: registry.clone(),
        store: store.clone(),
        confirms: Arc::new(MemoryConfirmState::new()),
        clock: clock.clone(),
        window: ReplayWindow::default(),
    })
    .unwrap();
    MailboxV1Service::new(
        RegistrationService::new(
            registry,
            AdmissionPolicy::open(NonZeroU64::new(1000).unwrap()),
            clock,
        ),
        Arc::new(reads),
        writes,
        store,
    )
}

fn caller(source: Option<SourceKeys>) -> Caller {
    Caller {
        local: PeerId::random(),
        remote: PeerId::random(),
        source,
        replica_treatment: false,
    }
}

fn prefix(n: u32) -> SourceKeys {
    SourceKeys::single_level(SourcePrefix::V4(n))
}

/// A real signed `Register` for a fresh mailbox.
fn register_request() -> Request {
    let record = Owner::new().record(1);
    Request::Register(Register::without_token(RegistrationRecord {
        mailbox_public_key: record.mailbox_public_key().serialize(),
        version: record.version(),
        write_public_key: record.write_public_key().serialize(),
        signature: *record.signature().as_bytes(),
    }))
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
        jobs.spawn(slot, hold(&jobs), (), move || {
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
    jobs.spawn(read_slot, hold(&jobs), (), || Response::Get {
        blobs: Vec::new(),
    });
    let write_slot = jobs.slots.try_take(JobClass::Write).unwrap();
    jobs.spawn(write_slot, hold(&jobs), (), || Response::Put);

    let mut answers = Vec::new();
    for _ in 0..2 {
        let finished = next_answer(
            &mut jobs,
            "an answer waited behind the parked Register jobs",
        )
        .await;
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
        let finished = next_answer(&mut jobs, "the job").await;
        assert_eq!(finished.response, Response::Register);
    }
}

#[tokio::test]
async fn a_job_slot_returns_when_the_loop_took_the_answer() {
    let mut jobs = jobs(64);
    let slot = jobs.slots.try_take(JobClass::Write).unwrap();
    jobs.spawn(slot, hold(&jobs), (), || Response::Put);
    let finished = next_answer(&mut jobs, "the job").await;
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
    jobs.spawn(slot, hold(&jobs), (), || {
        panic!("a store broke an invariant")
    });
    let finished = next_answer(&mut jobs, "the job").await;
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
    jobs.start_unreserved(&caller(Some(prefix(1))), register_request(), (), now);
    assert_eq!(jobs.slots.register.available_permits(), BOUND - 1);
    // The burst of the prefix is one: the second is dropped on the loop, before
    // any slot, thread or signature check.
    jobs.start_unreserved(&caller(Some(prefix(1))), register_request(), (), now);
    assert_eq!(
        jobs.slots.register.available_permits(),
        BOUND - 1,
        "the dropped Register took a slot"
    );
    // Another prefix has its own bucket.
    jobs.start_unreserved(&caller(Some(prefix(2))), register_request(), (), now);
    assert_eq!(jobs.slots.register.available_permits(), BOUND - 2);

    let mut answers = 0;
    for _ in 0..2 {
        let finished = next_answer(&mut jobs, "an admitted Register was not answered").await;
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
    Request::Register(Register::without_token(RegistrationRecord {
        mailbox_public_key: record.mailbox_public_key().serialize(),
        version: record.version(),
        write_public_key: record.write_public_key().serialize(),
        signature: *other.signature().as_bytes(),
    }))
}

#[tokio::test]
async fn a_register_with_a_bad_signature_is_charged_like_any_other() {
    let mut jobs = jobs(1);
    jobs.serve(service());
    let now = Instant::now();
    jobs.start_unreserved(&caller(Some(prefix(1))), forged_register_request(), (), now);
    jobs.start_unreserved(&caller(Some(prefix(1))), register_request(), (), now);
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
    jobs.start_unreserved(&caller(None), register_request(), (), now);
    jobs.start_unreserved(&caller(None), register_request(), (), now);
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
        jobs.start_unreserved(
            &caller(Some(prefix(1))),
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
    jobs.start_unreserved(
        &caller(Some(prefix(1))),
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
    jobs.start_unreserved(&caller(Some(prefix(1))), register_request(), (), now);
    assert_eq!(jobs.drops.counts(), (0, 1), "dropped for the full class");
    // The next one finds the bucket empty before it looks for a slot.
    jobs.start_unreserved(&caller(Some(prefix(1))), register_request(), (), now);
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
    jobs.start_unreserved(
        &caller(Some(prefix(1))),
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
    jobs.start_unreserved(&caller(Some(prefix(1))), register_request(), (), now);
    let capture = Capture::default();
    // `trace` shows every level: a drop must write nothing at all.
    tracing::subscriber::with_default(subscriber(capture.clone(), Some("trace")), || {
        for _ in 0..500 {
            jobs.start_unreserved(&caller(Some(prefix(1))), register_request(), (), now);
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
    jobs.start_unreserved(&caller(Some(prefix(1))), register_request(), (), now);
    assert_eq!(jobs.register_limiter.tracked_prefixes(), 1);
    jobs.sweep(now + Duration::from_secs(60));
    assert_eq!(jobs.register_limiter.tracked_prefixes(), 0);
}

// The confirm share of the write class.

/// The default bounds: 16 `Register`, 32 writes, 32 reads.
fn default_limits() -> MailboxJobLimits {
    MailboxJobLimits::new(16, 32, 32).unwrap()
}

fn write_limits(write: u32) -> MailboxJobLimits {
    MailboxJobLimits::new(16, write, 32).unwrap()
}

fn confirm_mailbox() -> Request {
    Request::ConfirmMailbox(ConfirmMailbox {
        mailbox_id: Owner::new().id(),
        confirm_ts_ms: 1_800_000_000_000,
        digests: MailboxBlobDigests::new(vec![MailboxBlobDigest::new([1; 32])]).unwrap(),
        signature: [0; SIGNATURE_BYTES],
    })
}

fn confirm_intro() -> Request {
    Request::ConfirmIntro(ConfirmIntro {
        account_id: [7; 32],
        device_id: 1,
        names: IntroBlobNames::new(vec![IntroBlobName::new([1; 32])]).unwrap(),
        auth_proof: [0; SIGNATURE_BYTES],
        challenge_nonce: ChallengeNonce::new([3; 32]),
    })
}

/// The `n`-th confirm of a flood, both kinds in turn.
fn a_confirm(n: usize) -> Request {
    if n.is_multiple_of(2) {
        confirm_mailbox()
    } else {
        confirm_intro()
    }
}

fn a_put() -> Request {
    register_and_write_cases()
        .into_iter()
        .find_map(|(name, request, _)| (name == "Put").then_some(request))
        .unwrap()
}

/// The share of the write slots a confirm may take, with the flood test below.
#[test]
fn confirms_take_at_most_their_share_of_the_write_slots_and_a_put_still_finds_one() {
    let slots = JobSlots::new(&default_limits());
    let confirms: Vec<_> = (0..16)
        .map(|n| slots.try_take_for(&a_confirm(n)).expect("within the share"))
        .collect();
    assert!(slots.try_take_for(&confirm_mailbox()).is_none(), "the 17th");
    assert!(slots.try_take_for(&confirm_intro()).is_none(), "the 17th");
    let puts: Vec<_> = (0..16)
        .map(|_| slots.try_take_for(&a_put()).expect("the rest of the class"))
        .collect();
    assert!(slots.try_take_for(&a_put()).is_none(), "the class is full");
    assert_eq!((confirms.len(), puts.len()), (16, 16));
    for (write, share) in [(1, 1), (2, 1), (3, 1), (4, 2), (32, 16), (512, 256)] {
        assert_eq!(confirm_share(write), share, "write {write}");
    }
}

#[test]
fn the_share_is_at_least_one_slot_and_a_small_class_keeps_the_rest_for_puts() {
    for write in [1_u32, 2, 3] {
        let slots = JobSlots::new(&write_limits(write));
        let held = slots.try_take_for(&confirm_mailbox()).expect("one confirm");
        assert!(
            slots.try_take_for(&confirm_intro()).is_none(),
            "write {write}"
        );
        let rest: Vec<_> = (1..write)
            .map(|_| slots.try_take_for(&a_put()).expect("a Put"))
            .collect();
        assert_eq!(rest.len() + 1, usize::try_from(write).unwrap());
        drop(held);
    }
}

#[test]
fn the_linking_confirm_is_outside_the_confirm_share() {
    let slots = JobSlots::new(&default_limits());
    let _confirms: Vec<_> = (0..16)
        .map(|n| slots.try_take_for(&a_confirm(n)).unwrap())
        .collect();
    let linking = register_and_write_cases()
        .into_iter()
        .find_map(|(name, request, _)| (name == "ConfirmLinkingIntro").then_some(request))
        .unwrap();
    assert!(slots.try_take_for(&linking).is_some());
}

#[tokio::test]
async fn a_confirm_slot_gives_back_its_share_when_the_loop_took_the_answer() {
    let mut jobs = MailboxJobs::none(&default_limits(), &budgets(), limiter(64));
    let slot = jobs.slots.try_take_for(&confirm_mailbox()).unwrap();
    jobs.spawn(slot, hold(&jobs), (), || Response::ConfirmMailbox);
    let finished = next_answer(&mut jobs, "the job").await;
    assert_eq!(jobs.slots.confirm_share.available_permits(), 15);
    assert_eq!(jobs.slots.write.available_permits(), 31);
    drop(finished);
    assert_eq!(jobs.slots.confirm_share.available_permits(), 16);
    assert_eq!(jobs.slots.write.available_permits(), 32);

    // And on a panic.
    let slot = jobs.slots.try_take_for(&confirm_intro()).unwrap();
    jobs.spawn(slot, hold(&jobs), (), || {
        panic!("a store broke an invariant")
    });
    let finished = next_answer(&mut jobs, "the job").await;
    assert_eq!(finished.response, Response::Error(ErrorCode::Internal));
    drop(finished);
    assert_eq!(jobs.slots.confirm_share.available_permits(), 16);
    assert_eq!(jobs.slots.write.available_permits(), 32);
}

/// A mailbox service over one `SQLite` store, as the production wiring builds
/// it: registry, blobs and confirm state in one file under one mutex.
fn sqlite_service(store: &Arc<SqliteMailboxStore>, clock: &Arc<ManualClock>) -> MailboxV1Service {
    use crate::mailbox_v1::{ConfirmParts, ConfirmService};

    let challenges = Arc::new(
        ChallengeBook::new(
            ChallengeLimits {
                ttl: Duration::from_secs(30),
                max_outstanding: 16,
                max_per_peer: 8,
                max_per_prefix: 8,
                prefixes: crate::challenge::test_prefixes(56),
            },
            clock.clone(),
            test_source(),
        )
        .unwrap(),
    );
    let reads = MailboxReadAuth::new(store.clone(), challenges).unwrap();
    let writes = WriteService::new(WriteParts {
        registry: store.clone(),
        store: store.clone(),
        confirms: store.clone(),
        clock: clock.clone(),
        window: ReplayWindow::default(),
    })
    .unwrap();
    let confirms = ConfirmService::new(ConfirmParts {
        registry: store.clone(),
        confirms: store.clone(),
        clock: clock.clone(),
        window: ReplayWindow::default(),
    })
    .unwrap();
    MailboxV1Service::new(
        RegistrationService::new(store.clone(), open(16).policy, clock.clone()),
        Arc::new(reads),
        writes,
        store.clone(),
    )
    .serving_confirms(Arc::new(confirms))
}

/// 32 confirms against a store whose mutex a probe holds (as a
/// long commit would) spawn 16 and drop 16, and a `Put` started after them
/// still finds a write slot and is answered once the probe lets go. The probe
/// holds the mutex and the flood fills the share before the `Put` starts, so
/// the order cannot race.
#[tokio::test(flavor = "multi_thread")]
async fn a_confirm_flood_parked_on_the_store_leaves_a_put_answered() {
    use pigeon_crypto::{
        mailbox_write_key::MailboxWriteKey, mailbox_write_proof::MailboxWriteProof,
    };

    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(
        SqliteMailboxStore::open(
            &dir.path().join("mailboxes.db"),
            StoreLimits {
                max_total_bytes: 10_000,
                max_blobs_per_mailbox: 10,
                mailbox_slots: None,
            },
        )
        .unwrap(),
    );
    let clock = Arc::new(ManualClock::at_unix_secs(1_800_000_000));
    let owner = Owner::new();
    let write_key = MailboxWriteKey::generate_for_tests().unwrap();
    store
        .register(
            &owner.record_for(1, &write_key.public_key().unwrap()),
            open(16),
        )
        .unwrap();
    let timestamp_ms = 1_800_000_000_000;
    let proof = MailboxWriteProof::sign(&write_key, &owner.id(), timestamp_ms, b"blob").unwrap();
    let honest_put = Request::Put(Put {
        mailbox_id: owner.id(),
        blob: b"blob".to_vec(),
        replica: false,
        proof: WriteProof {
            timestamp_ms,
            signature: *proof.signature().as_bytes(),
        },
    });
    let mut jobs = MailboxJobs::none(&default_limits(), &budgets(), limiter(64));
    jobs.serve(sqlite_service(&store, &clock));
    let now = Instant::now();

    let probe = store.hold_mutex_for_tests();
    for n in 0..32 {
        jobs.start_unreserved(&caller(Some(prefix(1))), a_confirm(n), (), now);
    }
    assert_eq!(jobs.drops.counts(), (0, 16), "16 spawned, 16 dropped");
    assert_eq!(jobs.slots.confirm_share.available_permits(), 0);
    assert_eq!(jobs.slots.write.available_permits(), 16);
    jobs.start_unreserved(&caller(Some(prefix(1))), honest_put, (), now);
    assert_eq!(jobs.drops.counts(), (0, 16), "the Put found a slot");
    drop(probe);

    let mut answers = Vec::new();
    for _ in 0..17 {
        let finished = next_answer(
            &mut jobs,
            "a job was not answered after the store was released",
        )
        .await;
        answers.push(finished.response);
    }
    assert_eq!(
        answers
            .iter()
            .filter(|answer| **answer == Response::Put)
            .count(),
        1,
        "{answers:?}"
    );
    assert_eq!(store.blob_count(&owner.id()).unwrap(), 1);
}

mod budget_tests;
