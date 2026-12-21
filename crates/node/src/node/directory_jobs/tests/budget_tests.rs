// SPDX-License-Identifier: AGPL-3.0-only
//! The byte budgets in the directory jobs: the answer reserve of every kind of
//! request, the refusal that is a dropped stream and spawns nothing, the share
//! of one source prefix, and the budgets that are whole after every way a
//! request ends. Nothing here waits for time except the hang guard of a job that
//! is parked on a real thread.

use pigeon_crypto::log_forms::{self, Watched};
use pigeon_net::budget::{ByteBudget, Reserve};
use pigeon_proto::directory::limits::{
    MAX_DIRECTORY_MESSAGE_BYTES, MAX_FETCH_BUNDLE_RESPONSE_BYTES, MAX_SMALL_RESPONSE_BYTES,
};
use pigeon_proto::identity_records::MAX_RECORD_BYTES;

use super::{
    super::super::directory_budget::{DirectoryResponseBudget, answer_reserve},
    *,
};
use crate::{
    connection_gate::{SourceKeys, SourcePrefix, native_source},
    logging::{subscriber, test_support::Capture},
};

const MIB: u64 = 1024 * 1024;

/// The keys of a source that counts at one level, the IPv4 source `number`.
fn prefix(number: u32) -> SourceKeys {
    SourceKeys::single_level(SourcePrefix::V4(number))
}

/// The reserve of one fetch of a record, the largest answer of the directory.
fn largest() -> u64 {
    MAX_DIRECTORY_MESSAGE_BYTES as u64
}

/// The byte budgets of the tests that fill the response budget: 1 MiB, which
/// holds 16 answers of the largest size, and a share of 128 KiB (two) for a
/// source prefix.
fn small_response_budget() -> DirectoryBudgets {
    DirectoryBudgets::new(32, 1).unwrap()
}

/// A reserve of the read budget of one request that reserves the cap of a
/// fetch.
fn read_reserve(budget: &std::sync::Arc<ByteBudget>) -> Reserve {
    budget
        .try_acquire(pigeon_proto::directory::limits::MAX_FETCH_REQUEST_BYTES)
        .unwrap()
}

fn read_budget() -> std::sync::Arc<ByteBudget> {
    ByteBudget::new(pigeon_proto::directory::limits::MAX_FETCH_REQUEST_BYTES as u64)
}

/// Every kind of request, by name, with the largest answer its kind can get.
fn every_kind_with_its_largest_answer() -> Vec<(&'static str, DirectoryRequest, DirectoryResponse)>
{
    let (alice, device, peer) = (Account::alice(), Device::new(1), PeerId::random());
    vec![
        (
            "PublishRecord",
            publish_request(),
            DirectoryResponse::PublishRecord { version: u64::MAX },
        ),
        (
            "PublishBundle",
            DirectoryRequest::PublishBundle(Box::new(alice.bundle(&device, 1))),
            DirectoryResponse::PublishBundle { version: u64::MAX },
        ),
        (
            "PublishPrekeys",
            DirectoryRequest::PublishPrekeys(Box::new(alice.batch(&peer, &device, 1, 2))),
            DirectoryResponse::PublishPrekeys {
                stored: u32::MAX,
                rejected: u32::MAX,
            },
        ),
        (
            "Unreadable",
            DirectoryRequest::decode_or_unreadable(&[0xff, 0xff]).unwrap(),
            DirectoryResponse::stale(u64::MAX),
        ),
        (
            "FetchRecord",
            fetch_request(),
            DirectoryResponse::FetchRecord {
                record: vec![0xA5; MAX_RECORD_BYTES],
            },
        ),
        (
            "FetchBundle",
            DirectoryRequest::FetchBundle {
                account_id: alice.account_id_bytes(),
                device_id: 1,
            },
            DirectoryResponse::FetchBundle {
                bundle: Box::new(alice.bundle(&device, 1)),
                one_time_prekey: Some(pigeon_proto::directory::OneTimePrekey {
                    id: u32::MAX,
                    public_key: [0x05; 33],
                }),
            },
        ),
    ]
}

#[test]
fn every_request_kind_has_an_answer_reserve_that_covers_its_largest_answer() {
    for (name, request, largest_answer) in every_kind_with_its_largest_answer() {
        let expected = match request {
            DirectoryRequest::FetchRecord { .. } => MAX_DIRECTORY_MESSAGE_BYTES,
            DirectoryRequest::FetchBundle { .. } => MAX_FETCH_BUNDLE_RESPONSE_BYTES,
            _ => MAX_SMALL_RESPONSE_BYTES,
        };
        assert_eq!(answer_reserve(&request), expected, "{name}");
        let encoded = largest_answer.encode().unwrap().len();
        assert!(
            encoded <= answer_reserve(&request),
            "{name}: the largest answer is {encoded} B, over its reserve"
        );
    }
}

#[test]
fn a_prefix_share_never_holds_more_than_an_eighth_of_the_budget() {
    let budget = DirectoryResponseBudget::new(&small_response_budget());
    let fetch = answer_reserve(&fetch_request());
    // 1 MiB / 8 is 128 KiB: two fetches of 64 KiB, the third is over the share
    // while the global budget has room (14 more of them).
    let first = budget.try_reserve(Some(prefix(1)), fetch).unwrap();
    let second = budget.try_reserve(Some(prefix(1)), fetch).unwrap();
    assert_eq!(budget.held_by(Some(prefix(1))), 2 * largest());
    assert!(
        budget.try_reserve(Some(prefix(1)), fetch).is_none(),
        "a third fetch is over the share of the prefix"
    );
    // The refusal left nothing behind in either ledger.
    assert_eq!(budget.free(), MIB - 2 * largest());
    assert_eq!(budget.held_by(Some(prefix(1))), 2 * largest());
    // Another prefix, and the bucket of the callers without a prefix, are served.
    let other = budget.try_reserve(Some(prefix(2)), fetch).unwrap();
    let none = budget.try_reserve(None, fetch).unwrap();
    assert!(budget.try_reserve(None, fetch).is_some());
    drop((first, second, other, none));
    assert_eq!(budget.held_by(Some(prefix(1))), 0);
    assert_eq!(budget.tracked_prefixes(), 0, "an idle table holds no entry");
}

#[tokio::test]
async fn one_prefix_cannot_hold_more_than_its_directory_share() {
    // End to end through `start`: a prefix that holds its whole share is dropped
    // at the loop and counted, and another prefix is still answered.
    let (_node, mut jobs, alice) =
        node_with_budgets(&gate_of(8, 8), 4, BOUND, &small_response_budget());
    let fetch_bytes = answer_reserve(&fetch(RecordKind::IdentityDoc, &alice));
    let _held: Vec<_> = (0..2)
        .map(|_| {
            jobs.responses
                .try_reserve(Some(prefix(2)), fetch_bytes)
                .unwrap()
        })
        .collect();
    let free_before = jobs.responses.free();

    jobs.start(
        Fixture::requester(2),
        fetch(RecordKind::IdentityDoc, &alice),
        None,
        (),
    );
    assert_eq!(jobs.drops.over_budget_count(), 1);
    assert_eq!(jobs.responses.free(), free_before, "nothing stays reserved");
    assert_eq!(
        jobs.slots.fetch.available_permits(),
        BOUND,
        "the refusal keeps no job slot"
    );

    jobs.start(
        Fixture::requester(3),
        fetch(RecordKind::IdentityDoc, &alice),
        None,
        (),
    );
    assert_eq!(jobs.drops.over_budget_count(), 1);
    assert_eq!(jobs.slots.fetch.available_permits(), BOUND - 1);
    // The answer of the other prefix is here, and its slot returns with it.
    let finished = next_answer(&mut jobs, "the answer of the other prefix").await;
    drop(finished);
    assert_eq!(jobs.slots.fetch.available_permits(), BOUND);
}

#[tokio::test]
async fn a_directory_fetch_over_the_response_budget_spawns_nothing() {
    let (_node, mut jobs, alice) =
        node_with_budgets(&gate_of(8, 8), 4, BOUND, &small_response_budget());
    let fetch_bytes = answer_reserve(&fetch(RecordKind::IdentityDoc, &alice));
    // 16 answers of 64 KiB fill 1 MiB, two for each of eight prefixes so that no
    // share is the limit here: the global budget is.
    let _held: Vec<_> = (10..18)
        .flat_map(|number| [number, number])
        .map(|number| {
            jobs.responses
                .try_reserve(Some(prefix(number)), fetch_bytes)
                .unwrap()
        })
        .collect();
    assert_eq!(jobs.responses.free(), 0);
    let read = read_budget();

    jobs.start(
        Fixture::requester(1),
        fetch(RecordKind::IdentityDoc, &alice),
        Some(read_reserve(&read)),
        (),
    );

    // Dropped at the loop: counted, no job slot kept (a spawned task would hold
    // it until the loop took the answer), nothing reserved for it, and its read
    // reserve is back with the request.
    assert_eq!(jobs.drops.over_budget_count(), 1);
    assert_eq!(jobs.slots.fetch.available_permits(), BOUND);
    assert_eq!(jobs.responses.free(), 0);
    assert_eq!(jobs.responses.held_by(Some(prefix(1))), 0);
    assert_eq!(
        read.free(),
        pigeon_proto::directory::limits::MAX_FETCH_REQUEST_BYTES as u64,
        "the read reserve went back with the request"
    );
    // And nothing was queued for the loop.
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert!(
        futures_now(jobs.next_finished()).is_none(),
        "a job was spawned for a request over the budget"
    );
}

/// The output of `future` if it is ready now.
fn futures_now<T>(future: impl std::future::Future<Output = T>) -> Option<T> {
    use libp2p::futures::FutureExt as _;
    future.now_or_never()
}

#[tokio::test]
async fn a_stalled_directory_reader_keeps_the_response_reserve_until_the_write_ends() {
    let (_node, mut jobs, alice) = node_with_budgets(&gate_of(8, 8), 4, BOUND, &budgets());
    let total = budgets().response_bytes();
    jobs.start(
        Fixture::requester(1),
        fetch(RecordKind::IdentityDoc, &alice),
        None,
        (),
    );
    let finished = tokio::time::timeout(HANG_GUARD, jobs.next_finished())
        .await
        .expect("the fetch was not answered")
        .unwrap();
    // The job is over and its answer is here: the reserve is still held.
    assert_eq!(jobs.responses.free(), total - largest());
    // The loop hands the answer to the codec and returns the slot: the reader has
    // not read, so the write has not ended, and the reserve stays.
    let ((), answer, slot) = finished.into_answer();
    drop(slot);
    assert_eq!(jobs.slots.fetch.available_permits(), BOUND);
    assert_eq!(
        jobs.responses.free(),
        total - largest(),
        "the reserve left with the slot, not with the job"
    );
    assert!(answer.is_some(), "a fetch of a missing record is answered");
    // The write ends (or its future is dropped): the reserve goes.
    drop(answer);
    assert_eq!(jobs.responses.free(), total);
}

#[tokio::test]
async fn the_response_reserve_is_returned_after_an_answer_a_panic_and_a_refusal() {
    let (_node, mut jobs, _alice) =
        node_with_budgets(&gate_of(8, 8), 4, 1, &small_response_budget());
    let total = MIB;
    // An answer.
    let slot = jobs.slots.try_take(JobClass::Fetch).unwrap();
    let reserved = jobs
        .responses
        .try_reserve(Some(prefix(1)), MAX_SMALL_RESPONSE_BYTES)
        .unwrap();
    jobs.spawn(slot, reserved, (), || Some(DirectoryResponse::stale(1)));
    let finished = next_answer(&mut jobs, "the answer of the first job").await;
    assert_eq!(
        jobs.responses.free(),
        total - MAX_SMALL_RESPONSE_BYTES as u64
    );
    drop(finished);
    assert_eq!(jobs.responses.free(), total, "after an answer");

    // A job that panics is answered INTERNAL and its reserve returns too.
    let slot = jobs.slots.try_take(JobClass::Fetch).unwrap();
    let reserved = jobs
        .responses
        .try_reserve(Some(prefix(1)), MAX_SMALL_RESPONSE_BYTES)
        .unwrap();
    jobs.spawn(slot, reserved, (), || panic!("a store broke an invariant"));
    let finished = next_answer(&mut jobs, "the answer of the panicking job").await;
    assert_eq!(
        finished.response,
        Some(DirectoryResponse::error(ErrorCode::Internal))
    );
    drop(finished);
    assert_eq!(jobs.responses.free(), total, "after a panic");

    // A job that returns nothing (the verification queue is full) is dropped
    // unanswered and its reserve returns with it.
    let slot = jobs.slots.try_take(JobClass::Fetch).unwrap();
    let reserved = jobs
        .responses
        .try_reserve(Some(prefix(1)), MAX_SMALL_RESPONSE_BYTES)
        .unwrap();
    jobs.spawn(slot, reserved, (), || None);
    let finished = next_answer(&mut jobs, "the answer of the job that returns nothing").await;
    let ((), answer, slot) = finished.into_answer();
    assert!(answer.is_none());
    drop(slot);
    assert_eq!(jobs.responses.free(), total, "after an answer that is none");

    // A class that is full takes no reserve at all.
    let _held = jobs.slots.try_take(JobClass::Fetch).unwrap();
    jobs.start(Fixture::requester(1), fetch_request(), None, ());
    assert_eq!(jobs.responses.free(), total, "class full");
    assert_eq!(jobs.drops.over_budget_count(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_directory_read_reserve_is_held_until_the_node_drops_the_request() {
    let gate = gate_of(1, 4);
    let (_node, mut jobs, alice) = node_with_share(&gate, 2, ROOMY_BOUND);
    let held = Saturated::of(&gate, 1, 0, alice.keys(), &alice.profile(1, "holder"));
    let read = read_budget();

    // A publish that parks on the verification gate: the job holds the request.
    jobs.start(
        Fixture::requester(2),
        publish(RecordKind::Profile, alice.profile(1, "Alice")),
        Some(read_reserve(&read)),
        (),
    );
    wait_until("the publish is parked", || gate.queued_for_tests() == 1).await;
    assert_eq!(read.free(), 0, "held while the request is being worked");

    // The work ends: the request is dropped with the job, and the reserve goes.
    drop(held);
    let finished = tokio::time::timeout(HANG_GUARD, jobs.next_finished())
        .await
        .expect("the publish was not answered")
        .unwrap();
    assert_eq!(
        read.free(),
        pigeon_proto::directory::limits::MAX_FETCH_REQUEST_BYTES as u64,
        "after the job"
    );
    drop(finished);
}

#[test]
fn the_directory_read_reserve_returns_with_the_request_on_every_path_of_start() {
    let whole = pigeon_proto::directory::limits::MAX_FETCH_REQUEST_BYTES as u64;
    let read = read_budget();

    // Not served: no service, the request is dropped on the spot.
    let mut jobs = DirectoryJobs::<()>::none(BOUND, &budgets());
    jobs.start(
        Fixture::requester(1),
        fetch_request(),
        Some(read_reserve(&read)),
        (),
    );
    assert_eq!(read.free(), whole, "not served");

    // The class is full.
    let (_node, mut jobs, _alice) = node_with_share(&gate_of(8, 8), 4, 1);
    let _full = jobs.slots.try_take(JobClass::Fetch).unwrap();
    jobs.start(
        Fixture::requester(1),
        fetch_request(),
        Some(read_reserve(&read)),
        (),
    );
    assert_eq!(read.free(), whole, "class full");

    // The share of the prefix is taken.
    let gate = gate_of(8, 8);
    let (node, mut jobs, alice) = node_with_share(&gate, 1, ROOMY_BOUND);
    let own = Fixture::requester(2);
    let _place = node
        .service
        .admit(
            &own,
            publish(RecordKind::Profile, alice.profile(1, "Alice")),
        )
        .unwrap();
    jobs.start(
        own,
        publish(RecordKind::Profile, alice.profile(2, "Alice")),
        Some(read_reserve(&read)),
        (),
    );
    assert_eq!(read.free(), whole, "over the share of the prefix");

    // No room for the answer.
    let (_node, mut jobs, alice) =
        node_with_budgets(&gate_of(8, 8), 4, BOUND, &small_response_budget());
    let _held: Vec<_> = (0..16)
        .map(|index| {
            jobs.responses
                .try_reserve(Some(prefix(10 + index / 2)), MAX_DIRECTORY_MESSAGE_BYTES)
                .unwrap()
        })
        .collect();
    jobs.start(
        Fixture::requester(1),
        fetch(RecordKind::IdentityDoc, &alice),
        Some(read_reserve(&read)),
        (),
    );
    assert_eq!(read.free(), whole, "over the response budget");
}

#[test]
fn over_budget_directory_requests_are_counted_in_the_summary_and_write_no_line_of_their_own() {
    let (_node, mut jobs, alice) =
        node_with_budgets(&gate_of(8, 8), 4, BOUND, &small_response_budget());
    let fetch_bytes = answer_reserve(&fetch(RecordKind::IdentityDoc, &alice));
    let _held: Vec<_> = (0..2)
        .map(|_| {
            jobs.responses
                .try_reserve(Some(prefix(2)), fetch_bytes)
                .unwrap()
        })
        .collect();
    let capture = Capture::default();
    // `trace` shows every level: a refusal must write nothing at all. The test
    // runs on one thread, so the guard covers the awaits.
    let guard = tracing::subscriber::set_default(subscriber(capture.clone(), Some("trace")));
    for _ in 0..40 {
        jobs.start(
            Fixture::requester(2),
            fetch(RecordKind::IdentityDoc, &alice),
            None,
            (),
        );
    }
    // The read budget refuses in the codec; the node only counts it.
    for _ in 0..2 {
        jobs.read_over_budget();
    }
    drop(guard);
    assert_eq!(capture.text(), "", "a refusal wrote a line of its own");
    tracing::subscriber::with_default(subscriber(capture.clone(), Some("info")), || {
        jobs.flush_summary();
    });
    let output = capture.text();
    assert_eq!(output.lines().count(), 1, "{output}");
    assert!(output.contains("over_budget=42"), "{output}");
    assert!(output.contains("directory/0"), "{output}");
    log_forms::assert_no_leaks(&output, &[Watched::given("a peer id", &["12D3Koo"])]);
    // A flush starts the count again, and an empty count writes nothing.
    tracing::subscriber::with_default(subscriber(capture.clone(), Some("info")), || {
        jobs.flush_summary();
    });
    assert_eq!(capture.text().lines().count(), 1, "{}", capture.text());
}

/// The bytes one fetch of a record reserves.
fn one_fetch() -> usize {
    answer_reserve(&fetch_request())
}

/// Reserves one fetch answer for each of `sources`, `rounds` times each, and returns the
/// holds that were granted.
fn reserve_fetches(
    budget: &DirectoryResponseBudget,
    sources: &[SourceKeys],
    rounds: usize,
) -> Vec<ResponseHold> {
    let fetch = answer_reserve(&fetch_request());
    (0..rounds)
        .flat_map(|_| sources)
        .filter_map(|source| budget.try_reserve(Some(*source), fetch))
        .collect()
}

#[test]
fn forty_base_prefixes_of_one_site_hold_the_site_share_of_the_directory_budget() {
    // 32 MiB: a base prefix and its /48 hold 4 MiB, its /32 16 MiB.
    let budget = DirectoryResponseBudget::new(&DirectoryBudgets::new(32, 32).unwrap());
    let one_site: Vec<_> = (0..40)
        .map(|subnet| native_source(0x2001, 0x0db8, 1, subnet))
        .collect();

    // Two answers of 64 KiB each from 40 base prefixes: 80 requests, 4 MiB holds 64.
    let held = reserve_fetches(&budget, &one_site, 2);

    assert_eq!(held.len() as u64, 4 * MIB / largest(), "16 of 80 refused");
    assert!(
        budget
            .try_reserve(Some(native_source(0x2001, 0x0db8, 2, 0)), one_fetch())
            .is_some(),
        "another /48 is served"
    );
}

#[test]
fn many_sites_of_one_allocation_hold_the_allocation_share_of_the_directory_budget() {
    let budget = DirectoryResponseBudget::new(&DirectoryBudgets::new(32, 32).unwrap());
    // Forty sites, eight answers each: no /48 reaches 4 MiB (512 KiB), the /32 reaches
    // 16 MiB.
    let sites: Vec<_> = (0..40)
        .map(|site| native_source(0x2001, 0x0db8, site, 0))
        .collect();

    let held = reserve_fetches(&budget, &sites, 8);

    assert_eq!(held.len() as u64, 16 * MIB / largest(), "64 of 320 refused");
    assert!(
        budget
            .try_reserve(Some(native_source(0x2001, 0x0db9, 0, 0)), one_fetch())
            .is_some(),
        "another /32 is served"
    );
}

#[test]
fn a_directory_answer_gives_back_every_level_and_a_refusal_charges_none() {
    let budget = DirectoryResponseBudget::new(&DirectoryBudgets::new(32, 32).unwrap());
    let sites: Vec<_> = (0..40)
        .map(|site| native_source(0x2001, 0x0db8, site, 0))
        .collect();
    let held = reserve_fetches(&budget, &sites, 8);
    let tables = budget.table_sizes();
    assert_eq!(tables, [40, 40, 1]);

    let refused = budget.try_reserve(Some(native_source(0x2001, 0x0db8, 40, 0)), one_fetch());
    assert!(refused.is_none());
    assert_eq!(budget.table_sizes(), tables, "a refusal adds no entry");

    drop(held);
    assert_eq!(budget.table_sizes(), [0, 0, 0]);
}
