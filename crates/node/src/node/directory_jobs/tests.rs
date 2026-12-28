// SPDX-License-Identifier: AGPL-3.0-only
//! The job slots of the directory (spec 4.5).

use std::num::NonZeroUsize;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use libp2p::PeerId;
use pigeon_proto::directory::{DirectoryRequest, DirectoryResponse, ErrorCode, RecordKind};

use super::{
    DirectoryJobs, Finished, Floor, JobClass, JobSlots, ResponseHold, Worked, run_blocking,
};
use crate::config::DirectoryBudgets;
use crate::directory::test_support::{
    Account, Device, Fixture, fetch, open_admission, publish, service_over_profiles,
};
use crate::directory::{Admitted, PublishShares};
use crate::records::gate_tests::support::{Saturated, gate_of};

mod budget_tests;
mod floor_tests;

/// A job bound small enough to fill in a test.
const BOUND: usize = 3;

/// The default byte budgets of the directory: 32 MiB each, which no test of
/// another subject fills.
fn budgets() -> DirectoryBudgets {
    DirectoryBudgets::new(32, 32).unwrap()
}

/// A reserve of one small answer of `jobs`, for a test that spawns a job by hand.
fn hold(jobs: &DirectoryJobs<()>) -> ResponseHold {
    jobs.responses
        .try_reserve(
            None,
            pigeon_proto::directory::limits::MAX_SMALL_RESPONSE_BYTES,
        )
        .unwrap()
}

/// The longest the test waits for an answer that must come at once. The wait
/// ends when the answer arrives, so this only stops a hang. It is under the
/// timeout of a mutant run (20 s), so a mutant that never answers fails a test
/// instead of timing the run out.
const HANG_GUARD: Duration = Duration::from_secs(5);

/// The next answer that `jobs` finished, which must come within [`HANG_GUARD`];
/// the failure names `what` was waited for.
async fn next_answer<C: Send + 'static>(jobs: &mut DirectoryJobs<C>, what: &str) -> Finished<C> {
    tokio::time::timeout(HANG_GUARD, jobs.next_finished())
        .await
        .unwrap_or_else(|_| panic!("hang guard: {what}"))
        .expect("the job channel closed")
}

fn publish_request() -> DirectoryRequest {
    DirectoryRequest::PublishRecord {
        kind: RecordKind::Profile,
        record: Vec::new(),
    }
}

fn fetch_request() -> DirectoryRequest {
    DirectoryRequest::FetchRecord {
        kind: RecordKind::Profile,
        account_id: [0; 32],
    }
}

#[test]
fn a_job_that_panics_is_answered_internal() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let floor = Some(Floor::Always);
    let broken = runtime.block_on(run_blocking(|| panic!("a store broke an invariant"), floor));
    let internal = DirectoryResponse::error(ErrorCode::Internal);
    assert_eq!(broken.response, Some(internal));
    assert_eq!(broken.floor, floor, "a panic waits as a refusal does");
}

#[tokio::test]
async fn a_job_that_returns_is_answered_as_it_says() {
    let stale = || Some(DirectoryResponse::stale(3));
    let answer = run_blocking(move || Worked::answered(stale(), None), Some(Floor::Always)).await;
    assert_eq!(answer.response, stale());
    assert_eq!(answer.floor, None, "the job names its floor");
}

#[tokio::test]
async fn a_job_that_returns_nothing_is_dropped_unanswered() {
    let answer = run_blocking(|| Worked::answered(None, None), None).await;
    assert_eq!(answer.response, None);
}

#[test]
fn a_publish_job_over_the_bound_is_dropped_before_any_task_starts() {
    for taken in [BOUND - 1, BOUND, BOUND + 1] {
        let slots = JobSlots::new(BOUND);
        let held: Vec<_> = (0..taken)
            .map(|_| slots.try_take(JobClass::Publish))
            .collect();
        let granted = held.iter().filter(|slot| slot.is_some()).count();
        // J - 1 and J slots are all granted; the one past J is not, and the
        // refusal is made by this call alone: no task or thread is involved.
        assert_eq!(granted, taken.min(BOUND), "{taken} requests");
        assert_eq!(
            held.last().is_some_and(Option::is_none),
            taken > BOUND,
            "{taken} requests"
        );
    }
}

#[test]
fn a_fetch_is_served_while_publish_jobs_are_full() {
    let slots = JobSlots::new(BOUND);
    let _publishes: Vec<_> = (0..BOUND)
        .map(|_| slots.try_take(JobClass::Publish).unwrap())
        .collect();
    assert!(slots.try_take(JobClass::Publish).is_none());
    assert!(slots.try_take(JobClass::Fetch).is_some());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_fetch_is_served_while_publish_jobs_are_parked_on_real_blocking_threads() {
    let mut jobs = DirectoryJobs::<()>::none(BOUND, &budgets());
    let mut releases = Vec::new();
    for _ in 0..BOUND {
        let slot = jobs.slots.try_take(JobClass::Publish).unwrap();
        let (release, parked) = mpsc::channel::<()>();
        releases.push(release);
        // A publish that waits on a real blocking thread, as one waits for the
        // verification gate or for the database writer.
        jobs.spawn(slot, hold(&jobs), (), move || {
            let _ = parked.recv();
            Some(DirectoryResponse::stale(1))
        });
    }
    assert!(jobs.slots.try_take(JobClass::Publish).is_none());

    let fetch_slot = jobs.slots.try_take(JobClass::Fetch).unwrap();
    jobs.spawn(fetch_slot, hold(&jobs), (), || {
        Some(DirectoryResponse::stale(2))
    });

    let first = tokio::time::timeout(HANG_GUARD, jobs.next_finished())
        .await
        .expect("the fetch was not served while the publish jobs were parked")
        .unwrap();
    assert_eq!(first.response, Some(DirectoryResponse::stale(2)));
    // Unpark the publishes and let them end, so that nothing outlives the test.
    drop(releases);
    for _ in 0..BOUND {
        let finished = next_answer(&mut jobs, "an unparked publish").await;
        assert_eq!(finished.response, Some(DirectoryResponse::stale(1)));
    }
}

#[tokio::test]
async fn a_job_slot_returns_when_the_loop_took_the_answer() {
    let mut jobs = DirectoryJobs::<()>::none(1, &budgets());
    let slot = jobs.slots.try_take(JobClass::Publish).unwrap();
    jobs.spawn(slot, hold(&jobs), (), || Some(DirectoryResponse::stale(1)));

    let finished = next_answer(&mut jobs, "the answer that returns the slot").await;

    // The work is over and its answer is here, but the loop has not sent it:
    // the slot is still out.
    assert!(jobs.slots.try_take(JobClass::Publish).is_none());
    drop(finished);
    assert!(jobs.slots.try_take(JobClass::Publish).is_some());
}

#[tokio::test]
async fn a_job_that_panics_gives_its_slot_back() {
    let mut jobs = DirectoryJobs::<()>::none(1, &budgets());
    let slot = jobs.slots.try_take(JobClass::Publish).unwrap();
    jobs.spawn(slot, hold(&jobs), (), || {
        panic!("a store broke an invariant")
    });

    let finished = next_answer(&mut jobs, "the answer of the job that panics").await;

    assert_eq!(
        finished.response,
        Some(DirectoryResponse::error(ErrorCode::Internal)),
        "a panic is answered, not dropped"
    );
    drop(finished);
    assert!(jobs.slots.try_take(JobClass::Publish).is_some());
}

/// The drop summary counts a refused read only when the node serves
/// `/pigeon/directory/0` (`node.rs`), so `serves` must say `true` with a service
/// and `false` without one.
#[test]
fn a_node_serves_the_directory_protocol_exactly_when_it_has_a_service() {
    let mut jobs = DirectoryJobs::<()>::none(1, &budgets());
    assert!(!jobs.serves(), "a node with no service serves nothing");
    let node = Fixture::with_gate_and_share(
        open_admission(10),
        gate_of(1, 1),
        NonZeroUsize::new(1).unwrap(),
    );
    jobs.serve(node.service.clone());
    assert!(jobs.serves(), "a node with a service serves the protocol");
}

#[test]
fn each_kind_of_request_has_the_class_of_its_work() {
    // All six variants of `DirectoryRequest`: a publish of a bundle or of
    // prekeys can wait for the write lock, so it must never take a fetch slot,
    // and a bundle fetch never waits for a permit, so it must never take a
    // publish slot.
    let (alice, device, peer) = (Account::alice(), Device::new(1), PeerId::random());
    let unreadable = DirectoryRequest::decode_or_unreadable(&[0xff, 0xff]).unwrap();
    assert!(matches!(unreadable, DirectoryRequest::Unreadable(_)));
    let classes = [
        (publish_request(), JobClass::Publish),
        (
            DirectoryRequest::PublishBundle(Box::new(alice.bundle(&device, 1))),
            JobClass::Publish,
        ),
        (
            DirectoryRequest::PublishPrekeys(Box::new(alice.batch(&peer, &device, 1, 2))),
            JobClass::Publish,
        ),
        (unreadable, JobClass::Publish),
        (fetch_request(), JobClass::Fetch),
        (
            DirectoryRequest::FetchBundle {
                account_id: alice.account_id_bytes(),
                device_id: 1,
            },
            JobClass::Fetch,
        ),
    ];
    for (request, class) in classes {
        assert_eq!(JobClass::of(&request), class, "{request:?}");
    }
}

/// A job bound that no test of the share can reach.
const ROOMY_BOUND: usize = 32;

/// Returns when `condition` holds; the only deadline is [`HANG_GUARD`]. It waits
/// without blocking its worker: what it waits for is made by tokio tasks.
async fn wait_until(what: &str, condition: impl Fn() -> bool) {
    let deadline = Instant::now() + HANG_GUARD;
    while !condition() {
        assert!(Instant::now() < deadline, "hang guard: {what}");
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
}

/// A node over `gate` that takes the account of alice, with a share of
/// `share` publishes per prefix, and jobs that serve it.
fn node_with_share(
    gate: &crate::directory::NodeGate,
    share: usize,
    bound: usize,
) -> (Fixture, DirectoryJobs<()>, Account) {
    node_with_budgets(gate, share, bound, &budgets())
}

/// As [`node_with_share`], with the byte budgets `budgets`.
fn node_with_budgets(
    gate: &crate::directory::NodeGate,
    share: usize,
    bound: usize,
    budgets: &DirectoryBudgets,
) -> (Fixture, DirectoryJobs<()>, Account) {
    let node = Fixture::with_gate_and_share(
        open_admission(10),
        gate.clone(),
        NonZeroUsize::new(share).unwrap(),
    );
    let alice = Account::alice();
    node.admit(&alice);
    let mut jobs = DirectoryJobs::<()>::none(bound, budgets);
    jobs.serve(node.service.clone());
    (node, jobs, alice)
}

fn shares_of(node: &Fixture) -> &PublishShares {
    &node.shares
}

#[tokio::test]
async fn a_share_returns_with_the_job_slot() {
    let (node, mut jobs, alice) = node_with_share(&gate_of(8, 8), 1, ROOMY_BOUND);
    let own = Fixture::requester(2);
    jobs.start(
        own,
        publish(RecordKind::Profile, alice.profile(1, "Alice")),
        None,
        (),
    );

    let finished = tokio::time::timeout(HANG_GUARD, jobs.next_finished())
        .await
        .expect("the publish was not answered")
        .unwrap();

    // The work is over and its answer is here, but the loop has not sent it: the
    // share is still out, so a second publish of the prefix is dropped.
    assert_eq!(shares_of(&node).in_flight_of(own.source), 1);
    jobs.start(
        own,
        publish(RecordKind::Profile, alice.profile(2, "Alice")),
        None,
        (),
    );
    assert_eq!(shares_of(&node).in_flight_of(own.source), 1);
    drop(finished);
    assert_eq!(shares_of(&node).in_flight_of(own.source), 0);
}

#[tokio::test]
async fn a_job_that_panics_gives_its_share_back() {
    let (node, mut jobs, _alice) = node_with_share(&gate_of(8, 8), 1, 1);
    let own = Fixture::requester(2);
    let Admitted { share, .. } = node
        .service
        .admit(&own, publish(RecordKind::Profile, Vec::new()))
        .unwrap();
    let slot = jobs
        .slots
        .try_take(JobClass::Publish)
        .unwrap()
        .holding(share);
    jobs.spawn(slot, hold(&jobs), (), || {
        panic!("a store broke an invariant")
    });

    let finished = next_answer(&mut jobs, "the answer of the publish that panics").await;

    assert_eq!(
        finished.response,
        Some(DirectoryResponse::error(ErrorCode::Internal))
    );
    drop(finished);
    assert_eq!(shares_of(&node).in_flight_of(own.source), 0);
    assert!(jobs.slots.try_take(JobClass::Publish).is_some());
}

#[tokio::test(flavor = "multi_thread")]
async fn the_publish_over_the_share_takes_no_job_slot() {
    let gate = gate_of(1, 4);
    let (_node, mut jobs, alice) = node_with_share(&gate, 1, 2);
    let held = Saturated::of(&gate, 1, 0, alice.keys(), &alice.profile(1, "holder"));
    let own = Fixture::requester(2);
    jobs.start(
        own,
        publish(RecordKind::Profile, alice.profile(1, "Alice")),
        None,
        (),
    );
    wait_until("the first publish is parked", || {
        gate.queued_for_tests() == 1
    })
    .await;

    jobs.start(
        own,
        publish(RecordKind::Profile, alice.profile(2, "Alice")),
        None,
        (),
    );

    // The bound is 2 and one publish is in flight: the dropped one took no slot,
    // so exactly one is left.
    assert!(jobs.slots.try_take(JobClass::Publish).is_some());
    drop(held);
    let finished = tokio::time::timeout(HANG_GUARD, jobs.next_finished())
        .await
        .expect("the parked publish was not answered");
    assert!(finished.is_some());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_prefix_at_its_share_adds_nothing_to_the_wait_queue() {
    let gate = gate_of(1, 4);
    let (_node, mut jobs, alice) = node_with_share(&gate, 1, ROOMY_BOUND);
    let held = Saturated::of(&gate, 1, 0, alice.keys(), &alice.profile(1, "holder"));
    let profile = |version: u64| publish(RecordKind::Profile, alice.profile(version, "Alice"));
    jobs.start(Fixture::requester(2), profile(1), None, ());
    wait_until("the first publish is queued", || {
        gate.queued_for_tests() == 1
    })
    .await;

    // A flood from the same prefix: none of it reaches the queue (a dropped
    // request starts no thread, so the count is final when `start` returns).
    for version in 2..10 {
        jobs.start(Fixture::requester(2), profile(version), None, ());
    }
    assert_eq!(gate.queued_for_tests(), 1, "the flood reached the queue");

    // Another prefix is queued behind it and answered.
    jobs.start(Fixture::requester(3), profile(10), None, ());
    wait_until("the other prefix is queued", || {
        gate.queued_for_tests() == 2
    })
    .await;
    drop(held);
    for _ in 0..2 {
        let finished = tokio::time::timeout(HANG_GUARD, jobs.next_finished())
            .await
            .expect("a queued publish was not answered");
        assert!(finished.unwrap().response.is_some());
    }
}

#[tokio::test]
async fn a_publish_the_job_bound_refuses_gives_its_share_back() {
    let (node, mut jobs, alice) = node_with_share(&gate_of(8, 8), 2, 1);
    let _full = jobs.slots.try_take(JobClass::Publish).unwrap();
    let own = Fixture::requester(2);

    jobs.start(
        own,
        publish(RecordKind::Profile, alice.profile(1, "Alice")),
        None,
        (),
    );

    assert_eq!(shares_of(&node).in_flight_of(own.source), 0);
    assert_eq!(shares_of(&node).prefixes_in_flight(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_fetch_is_served_while_every_permit_and_the_whole_share_are_held() {
    let gate = gate_of(1, 1);
    let (_node, mut jobs, alice) = node_with_share(&gate, 1, ROOMY_BOUND);
    let held = Saturated::of(&gate, 1, 0, alice.keys(), &alice.profile(1, "holder"));
    let own = Fixture::requester(2);
    jobs.start(
        own,
        publish(RecordKind::Profile, alice.profile(1, "Alice")),
        None,
        (),
    );
    wait_until("the publish holds the share and waits", || {
        gate.queued_for_tests() == 1
    })
    .await;

    jobs.start(own, fetch(RecordKind::IdentityDoc, &alice), None, ());

    let first = tokio::time::timeout(HANG_GUARD, jobs.next_finished())
        .await
        .expect("the fetch was not served")
        .unwrap();
    assert!(matches!(
        first.response,
        Some(DirectoryResponse::FetchRecord { .. })
    ));
    drop(first);
    drop(held);
    let _ = tokio::time::timeout(HANG_GUARD, jobs.next_finished()).await;
}

/// A `Profile` store that breaks an invariant on every call.
struct PanickingProfiles;

impl crate::records::profile::ProfileStore for PanickingProfiles {
    fn publish(
        &self,
        _record: &[u8],
    ) -> Result<crate::records::RecordPublishOutcome, crate::records::RecordStoreError> {
        panic!("a store broke an invariant");
    }

    fn fetch(
        &self,
        _account_id: &[u8; 32],
    ) -> Result<Option<Vec<u8>>, crate::records::RecordStoreError> {
        panic!("a store broke an invariant");
    }
}

#[tokio::test]
async fn a_store_that_panics_answers_internal_and_frees_the_slot() {
    let (service, shares, _files) =
        service_over_profiles(std::sync::Arc::new(PanickingProfiles), NonZeroUsize::MIN);
    let mut jobs = DirectoryJobs::<()>::none(1, &budgets());
    jobs.serve(service);
    let own = Fixture::requester(2);

    jobs.start(own, publish(RecordKind::Profile, vec![1, 2, 3]), None, ());
    let finished = next_answer(&mut jobs, "the answer of the store that panics").await;

    // The panic is answered, not dropped, and the share and the job slot are
    // still out until the loop has taken the answer, then both are free.
    assert_eq!(
        finished.response,
        Some(DirectoryResponse::error(ErrorCode::Internal))
    );
    assert_eq!(shares.in_flight_of(own.source), 1);
    drop(finished);
    assert_eq!(shares.in_flight_of(own.source), 0);
    assert!(jobs.slots.try_take(JobClass::Publish).is_some());
}
