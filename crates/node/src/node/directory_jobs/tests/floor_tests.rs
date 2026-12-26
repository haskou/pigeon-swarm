// SPDX-License-Identifier: AGPL-3.0-only
//! An answer on a connection that named a network leaves at a whole multiple of the
//! floor after its request, and holds no slot, no share, no reserve and no lock of the
//! database while it waits (ADR 0038 section 2.3). The clock is stepped by hand: no test
//! measures time.

use libp2p::swarm::ConnectionId;
use pigeon_proto::directory::DirectoryWireError;
use tokio::time::{Instant, advance};

use super::*;
use crate::{
    directory::{Requester, test_support::SERVED},
    networks::{
        Floor, PRIVATE_REFUSAL_FLOOR, Route, STEPS,
        test_support::{ONE, Scene, id, proof, unreadable},
    },
};

const NANO: Duration = Duration::from_nanos(1);

fn requester() -> Requester {
    Requester {
        at: Instant::now().into_std(),
        ..Fixture::requester(1)
    }
}

fn free(jobs: &DirectoryJobs<()>, class: JobClass) -> usize {
    match class {
        JobClass::Publish => jobs.slots.publish.available_permits(),
        JobClass::Fetch => jobs.slots.fetch.available_permits(),
    }
}

/// Lets the job end on its real thread, which the stepped clock does not see. The
/// clock stands still meanwhile.
async fn job_ended(jobs: &DirectoryJobs<()>, class: JobClass) {
    let guard = std::time::Instant::now() + HANG_GUARD;
    while free(jobs, class) < BOUND {
        assert!(std::time::Instant::now() < guard, "hang guard: the slot");
        tokio::task::yield_now().await;
    }
}

#[tokio::test(start_paused = true)]
async fn every_answer_leaves_at_a_whole_multiple_and_holds_nothing_while_it_waits() {
    let fixture = Fixture::new(open_admission(1));
    let alice = Account::alice();
    let doc = alice.doc(1, &[SERVED]);
    let requests = [
        ("a success", publish(RecordKind::IdentityDoc, doc)),
        ("a refusal", publish(RecordKind::IdentityDoc, Vec::new())),
        ("nothing found", fetch(RecordKind::Profile, &alice)),
        (
            "a request that cannot be read",
            DirectoryRequest::Unreadable(DirectoryWireError::Malformed),
        ),
    ];
    for (work, leaves_after) in STEPS {
        for (what, request) in requests.clone() {
            let what = format!("{what}, {work:?} of work");
            let mut jobs = DirectoryJobs::<()>::none(BOUND, &budgets());
            let room = jobs.responses.free();
            let class = JobClass::of(&request);
            let route = Route {
                service: fixture.service.clone(),
                floor: Floor::Always,
            };
            jobs.start_routed(route, requester(), request, None, ());
            assert_eq!(free(&jobs, class), BOUND - 1, "{what}: it takes a slot");
            // Before the task of the job runs, so the job ends at this moment.
            advance(work).await;

            job_ended(&jobs, class).await;

            assert_eq!(jobs.responses.free(), room, "{what}");
            assert_eq!(fixture.shares.prefixes_in_flight(), 0, "{what}");
            let other = rusqlite::Connection::open(&fixture.path).unwrap();
            other.busy_timeout(Duration::ZERO).unwrap();
            other
                .execute_batch("BEGIN IMMEDIATE; ROLLBACK;")
                .unwrap_or_else(|error| panic!("{what} holds the write lock: {error}"));
            if let Some(before) = leaves_after.saturating_sub(work).checked_sub(NANO) {
                advance(before).await;
                tokio::task::yield_now().await;
                assert!(jobs.finished.try_recv().is_err(), "{what} is early");
                advance(NANO).await;
            }
            let due = Instant::now();
            let answer = next_answer(&mut jobs, &what).await;
            assert_eq!(due.elapsed(), Duration::ZERO, "{what} is late");
            assert!(answer.response.is_some(), "{what}");
            assert!(answer.slot.is_none() && answer.hold.is_none(), "{what}");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn an_answer_in_the_public_network_waits_for_nothing() {
    let fixture = Fixture::new(open_admission(1));
    let mut jobs = DirectoryJobs::<()>::none(BOUND, &budgets());
    jobs.serve(fixture.service.clone());
    let start = Instant::now();

    let request = fetch(RecordKind::Profile, &Account::alice());
    jobs.start(requester(), request, None, ());
    let answer = next_answer(&mut jobs, "the answer in the public network").await;

    assert_eq!(start.elapsed(), Duration::ZERO);
    assert!(answer.slot.is_some() && answer.hold.is_some());
}

#[tokio::test(start_paused = true)]
async fn the_answer_to_a_member_leaves_at_once_and_its_failure_at_the_floor() {
    let scene = Scene::new();
    let (alice, device) = (Account::alice(), Device::new(1));
    scene.bring_in(ONE, &alice, &device);
    let networks = scene.open();
    let member = proof(&alice, &device).1;
    let raw = scene.raw(ONE);
    for (readable, waits) in [(true, Duration::ZERO), (false, PRIVATE_REFUSAL_FLOOR)] {
        if !readable {
            unreadable(&raw);
        }
        let mut jobs = DirectoryJobs::<()>::none(BOUND, &budgets());
        let request = fetch(RecordKind::IdentityDoc, &alice);
        let route = networks.directory(&id(ONE), Some(&member), &request);
        let start = Instant::now();
        jobs.start_routed(route, requester(), request, None, ());
        let answer = next_answer(&mut jobs, "the answer to a member").await;
        assert_eq!(start.elapsed(), waits);
        assert_eq!(answer.slot.is_some(), readable);
        let record = matches!(answer.response, Some(DirectoryResponse::FetchRecord { .. }));
        assert_eq!(record, readable);
        let internal = Some(DirectoryResponse::error(ErrorCode::Internal));
        assert_eq!(answer.response == internal, !readable);
        assert!(answer.proved.is_none());
    }
}

/// The jobs of a node, whose publish share for one source is `share`.
fn proving(share: usize) -> (DirectoryJobs<()>, Fixture) {
    let share = NonZeroUsize::new(share).unwrap();
    let gate = crate::records::verification_gate::roomy_gate_for_tests();
    let fixture = Fixture::with_gate_and_share(open_admission(1), gate, share);
    let mut jobs = DirectoryJobs::<()>::none(BOUND, &budgets());
    jobs.serve(fixture.service.clone());
    (jobs, fixture)
}

fn connection() -> ConnectionId {
    ConnectionId::new_unchecked(7)
}

fn list() -> DirectoryResponse {
    DirectoryResponse::ProveAccess {
        networks: Vec::new(),
        incomplete: false,
    }
}

#[tokio::test(start_paused = true)]
async fn the_answer_to_a_proof_waits_for_the_floor_whatever_it_says() {
    let proven = proof(&Account::alice(), &Device::new(1)).1;
    for (work, leaves_after) in STEPS {
        for device in [Some(proven), None] {
            let (mut jobs, fixture) = proving(BOUND);
            let room = jobs.responses.free();
            let start = Instant::now();
            jobs.start_proof(connection(), requester(), None, (), move || {
                (list(), device)
            });
            assert_eq!(free(&jobs, JobClass::Publish), BOUND - 1);
            advance(work).await;
            job_ended(&jobs, JobClass::Publish).await;
            assert_eq!(jobs.responses.free(), room);
            assert_eq!(fixture.shares.prefixes_in_flight(), 0);
            if let Some(before) = leaves_after.saturating_sub(work).checked_sub(NANO) {
                advance(before).await;
                tokio::task::yield_now().await;
                assert!(jobs.finished.try_recv().is_err(), "{work:?}: early");
                advance(NANO).await;
            }
            let answer = next_answer(&mut jobs, "the answer to a proof").await;
            assert_eq!(start.elapsed(), leaves_after, "{work:?}: late");
            assert_eq!(answer.response, Some(list()));
            let same = answer.proved.map(|(at, device)| (at, device == proven));
            assert_eq!(same, device.map(|_| (connection(), true)));
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_proof_whose_check_breaks_is_answered_internal_at_the_floor_and_proves_nothing() {
    let (mut jobs, _fixture) = proving(BOUND);
    let start = Instant::now();
    jobs.start_proof(connection(), requester(), None, (), || {
        panic!("a store broke")
    });
    let answer = next_answer(&mut jobs, "the broken check").await;
    assert_eq!(start.elapsed(), PRIVATE_REFUSAL_FLOOR);
    let internal = DirectoryResponse::error(ErrorCode::Internal);
    assert_eq!(answer.response, Some(internal));
    assert!(answer.proved.is_none());
}

#[tokio::test(start_paused = true)]
async fn a_proof_is_not_checked_without_a_service_a_share_or_a_slot() {
    let never = || -> (DirectoryResponse, Option<_>) { panic!("the check ran") };
    let mut closed = DirectoryJobs::<()>::none(BOUND, &budgets());
    closed.start_proof(connection(), requester(), None, (), never);
    assert_eq!(free(&closed, JobClass::Publish), BOUND, "no directory");

    let (mut jobs, fixture) = proving(1);
    let held = fixture.service.admit(&requester(), publish_request());
    jobs.start_proof(connection(), requester(), None, (), never);
    assert_eq!(free(&jobs, JobClass::Publish), BOUND, "no share left");
    drop(held);

    let slots: Vec<_> = (0..BOUND)
        .map(|_| jobs.slots.try_take(JobClass::Publish).unwrap())
        .collect();
    jobs.start_proof(connection(), requester(), None, (), never);
    assert_eq!(fixture.shares.prefixes_in_flight(), 0, "no slot left");
    drop(slots);
}
