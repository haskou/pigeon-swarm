// SPDX-License-Identifier: AGPL-3.0-only
//! A refusal on a connection that named a network leaves at a whole multiple of the
//! floor after its request, and holds no slot, no reserve and no lock of the database
//! while it waits (ADR 0038 section 2.3). The clock is stepped by hand: no test measures
//! time.

use tokio::time::advance;

use super::*;
use crate::networks::{PRIVATE_REFUSAL_FLOOR, STEPS};

const NANO: Duration = Duration::from_nanos(1);

/// The moment of the stepped clock, as the loop reads it for a request.
fn now() -> Instant {
    tokio::time::Instant::now().into_std()
}

fn free(jobs: &MailboxJobs<()>, class: JobClass) -> usize {
    match class {
        JobClass::Register => jobs.slots.register.available_permits(),
        JobClass::Write => jobs.slots.write.available_permits(),
        JobClass::Read => jobs.slots.read.available_permits(),
    }
}

/// Lets the job end on its real thread, which the stepped clock does not see. The
/// clock stands still meanwhile.
async fn job_ended(jobs: &MailboxJobs<()>, class: JobClass) {
    let guard = Instant::now() + HANG_GUARD;
    while free(jobs, class) < BOUND {
        assert!(Instant::now() < guard, "hang guard: the slot");
        tokio::task::yield_now().await;
    }
}

/// The answer of `jobs`, which must come when the clock has moved by `wait`, and not one
/// nanosecond before.
async fn answer_after(jobs: &mut MailboxJobs<()>, wait: Duration, what: &str) -> Finished<()> {
    if let Some(before) = wait.checked_sub(NANO) {
        advance(before).await;
        tokio::task::yield_now().await;
        assert!(jobs.finished.try_recv().is_err(), "{what} is early");
        advance(NANO).await;
    }
    let due = tokio::time::Instant::now();
    let answer = tokio::time::timeout(HANG_GUARD, jobs.next_finished())
        .await
        .unwrap_or_else(|_| panic!("hang guard: {what}"))
        .unwrap();
    assert_eq!(due.elapsed(), Duration::ZERO, "{what} is late");
    assert!(answer.slot.is_none() && answer.hold.is_none(), "{what}");
    answer
}

fn route(service: &Arc<MailboxV1Service>, floor: Floor) -> Route<Arc<MailboxV1Service>> {
    Route {
        service: Arc::clone(service),
        floor,
    }
}

/// A node on a real file, which the test opens a second time.
fn on_a_file() -> (
    Arc<MailboxV1Service>,
    rusqlite::Connection,
    tempfile::TempDir,
) {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("mailboxes.db");
    let limits = StoreLimits {
        max_total_bytes: 1 << 30,
        max_blobs_per_mailbox: 10,
        mailbox_slots: None,
    };
    let store = Arc::new(SqliteMailboxStore::open(&path, limits).unwrap());
    let clock = Arc::new(ManualClock::at_unix_secs(1_800_000_000));
    let service = Arc::new(sqlite_service(&store, &clock));
    let other = rusqlite::Connection::open(&path).unwrap();
    other.busy_timeout(Duration::ZERO).unwrap();
    (service, other, folder)
}

#[tokio::test(start_paused = true)]
async fn a_refusal_leaves_at_a_whole_multiple_and_holds_nothing_while_it_waits() {
    let (service, other, _folder) = on_a_file();
    for (work, leaves_after) in STEPS {
        let cases = register_and_write_cases().into_iter().chain(read_cases());
        for (what, request, class) in cases {
            let what = format!("{what}, {work:?} of work");
            let mut jobs = jobs(10);
            let room = jobs.responses.free();
            jobs.start_routed(
                route(&service, Floor::Always),
                &caller(None),
                request,
                None,
                (),
                now(),
            );
            assert_eq!(free(&jobs, class), BOUND - 1, "{what}: it takes a slot");
            // Before the task of the job runs, so the job ends at this moment.
            advance(work).await;

            job_ended(&jobs, class).await;

            assert_eq!(jobs.responses.free(), room, "{what}");
            other
                .execute_batch("BEGIN IMMEDIATE; ROLLBACK;")
                .unwrap_or_else(|error| panic!("{what} holds the write lock: {error}"));
            answer_after(&mut jobs, leaves_after.saturating_sub(work), &what).await;
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_success_held_by_a_mailbox_key_leaves_at_once_and_its_refusal_waits() {
    let service = Arc::new(service());
    let mut jobs = jobs(10);
    let start = tokio::time::Instant::now();

    let rule = Floor::UnlessSuccess;
    let success = register_request();
    jobs.start_routed(
        route(&service, rule),
        &caller(None),
        success,
        None,
        (),
        now(),
    );
    let answer = next_answer(&mut jobs, "the job").await;
    assert_eq!(answer.response, Response::Register);
    assert_eq!(start.elapsed(), Duration::ZERO);
    assert!(answer.slot.is_some() && answer.hold.is_some());
    drop(answer);

    let refused = forged_register_request();
    jobs.start_routed(
        route(&service, rule),
        &caller(None),
        refused,
        None,
        (),
        now(),
    );
    job_ended(&jobs, JobClass::Register).await;
    let answer = answer_after(&mut jobs, PRIVATE_REFUSAL_FLOOR, "a forged register").await;
    assert!(matches!(answer.response, Response::Error(_)));
}

#[tokio::test(start_paused = true)]
async fn a_request_that_no_job_ran_for_is_refused_at_a_whole_multiple() {
    let service = Arc::new(service());
    for (work, leaves_after) in STEPS {
        // No room for the answer.
        let mut full = MailboxJobs::none(&limits(), &budgets(), limiter(10));
        let (_, request, class) = read_cases().remove(0);
        let _held: Vec<_> =
            std::iter::from_fn(|| full.responses.try_reserve(None, &request)).collect();
        let arrival = now();
        advance(work).await;
        full.start_routed(
            route(&service, Floor::UnlessSuccess),
            &caller(None),
            request,
            None,
            (),
            arrival,
        );
        assert_eq!(free(&full, class), BOUND);
        let answer = answer_after(&mut full, leaves_after.saturating_sub(work), "no room").await;
        assert_eq!(answer.response, Response::Error(ErrorCode::Internal));

        // A request that cannot be read.
        let mut jobs = jobs(10);
        let arrival = now();
        advance(work).await;
        jobs.refuse_later((), ErrorCode::Invalid, arrival);
        let answer = answer_after(&mut jobs, leaves_after.saturating_sub(work), "unreadable").await;
        assert_eq!(answer.response, Response::Error(ErrorCode::Invalid));
    }
}
