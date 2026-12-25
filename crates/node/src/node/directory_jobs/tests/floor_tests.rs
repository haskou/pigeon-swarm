// SPDX-License-Identifier: AGPL-3.0-only
//! An answer on a connection that named a network leaves at a whole multiple of the
//! floor after its request, and holds no slot, no share, no reserve and no lock of the
//! database while it waits (ADR 0038 section 2.3). The clock is stepped by hand: no test
//! measures time.

use pigeon_proto::directory::DirectoryWireError;
use tokio::time::{Instant, advance};

use super::*;
use crate::{
    directory::{Requester, test_support::SERVED},
    networks::{Floor, Route, STEPS},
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
    let answer = next_answer(&mut jobs, "an answer in the public network").await;

    assert_eq!(start.elapsed(), Duration::ZERO);
    assert!(answer.slot.is_some() && answer.hold.is_some());
}
