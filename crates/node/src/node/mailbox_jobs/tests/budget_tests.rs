// SPDX-License-Identifier: AGPL-3.0-only
//! The byte budgets in the mailbox jobs: the answer
//! reserve of every kind of request, the refusal that is `INTERNAL` and spawns
//! nothing, the share of one source prefix, and the budgets that are whole
//! after every way a request ends. Nothing here waits for time.

use pigeon_crypto::log_forms::{self, Watched};
use pigeon_net::budget::{ByteBudget, Reserve};
use pigeon_proto::mailbox_v1::limits::{
    MAX_FETCH_LINKING_BUNDLE_RESPONSE_BYTES, MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES,
    MAX_SMALL_RESPONSE_BYTES,
};

use super::{super::super::mailbox_budget::answer_reserve, *};
use crate::connection_gate::native_source;

const MIB: u64 = 1024 * 1024;

fn get() -> Request {
    read_cases()
        .into_iter()
        .find_map(|(name, request, _)| (name == "Get").then_some(request))
        .unwrap()
}

fn largest() -> u64 {
    MAX_RESPONSE_BYTES as u64
}

/// Jobs that serve, with a response budget of `response_mib` and a read budget
/// nothing here fills.
fn jobs_with_response_budget(response_mib: u32) -> MailboxJobs<()> {
    let mut jobs = MailboxJobs::none(
        &limits(),
        &MailboxBudgets::new(128, response_mib).unwrap(),
        limiter(64),
    );
    jobs.serve(service());
    jobs
}

#[test]
fn every_request_kind_has_an_answer_reserve() {
    let largest_answer = MAX_RESPONSE_BYTES;
    for (name, request, _) in register_and_write_cases().into_iter().chain(read_cases()) {
        let expected = match request {
            Request::Get(_) | Request::ReadIntro(_) => largest_answer,
            Request::FetchLinkingBundle(_) => MAX_FETCH_LINKING_BUNDLE_RESPONSE_BYTES,
            _ => MAX_SMALL_RESPONSE_BYTES,
        };
        assert_eq!(answer_reserve(&request), expected, "{name}");
    }
    // The small reserve covers every answer that carries no blob.
    for response in [
        Response::Put,
        Response::Register,
        Response::Challenge {
            nonce: ChallengeNonce::new([0xFF; 32]),
        },
        Response::ReserveIntro {
            ticket: IntroTicket::new([0xFF; 32]),
        },
        Response::PutIntro,
        Response::PublishLinkingBundle,
        Response::CloseLinking,
        Response::ConfirmLinkingIntro,
        Response::ConfirmMailbox,
        Response::ConfirmIntro,
        Response::TimestampRefused {
            node_time_ms: u64::MAX,
        },
        Response::Error(ErrorCode::Internal),
    ] {
        assert!(
            response.encode().unwrap().len() <= MAX_SMALL_RESPONSE_BYTES,
            "{response:?}"
        );
    }
}

#[tokio::test]
async fn a_get_over_the_response_budget_spawns_nothing_and_is_answered_internal() {
    // 2 MiB holds one largest answer: with one held by another prefix, a `Get`
    // does not fit the global budget (the prefix share is not the limit here).
    let mut jobs = jobs_with_response_budget(2);
    let other = jobs
        .responses
        .try_reserve(Some(prefix(2)), &get())
        .expect("the first Get fits");
    let free_before = jobs.responses.free();
    jobs.start_unreserved(&caller(Some(prefix(1))), get(), (), Instant::now());
    let finished = tokio::time::timeout(HANG_GUARD, jobs.next_finished())
        .await
        .expect("the refusal is queued at once")
        .unwrap();
    // A job that ran would answer `DENIED` (no such mailbox): it did not run.
    assert_eq!(finished.response, Response::Error(ErrorCode::Internal));
    assert_eq!(jobs.drops.over_budget_count(), 1);
    assert_eq!(jobs.responses.free(), free_before, "nothing stays reserved");
    // The refusal takes the class slot like any answer until the loop took it.
    assert_eq!(jobs.slots.read.available_permits(), BOUND - 1);
    let ((), answer, slot) = finished.into_answer();
    drop(slot);
    assert_eq!(jobs.slots.read.available_permits(), BOUND);
    // And it is an inline answer: it holds no reserve of its own.
    assert_eq!(
        answer.response(),
        &Response::Error(ErrorCode::Internal),
        "the code the SDK reads as a transport error"
    );
    assert_eq!(jobs.responses.free(), free_before);
    drop(other);
    assert_eq!(jobs.responses.free(), 2 * MIB);
}

#[tokio::test]
async fn a_stalled_reader_keeps_the_response_reserve_until_the_write_ends_or_times_out() {
    let mut jobs = jobs_with_response_budget(2);
    let now = Instant::now();
    jobs.start_unreserved(&caller(Some(prefix(1))), get(), (), now);
    let finished = jobs.next_finished().await.unwrap();
    assert_eq!(jobs.responses.free(), 2 * MIB - largest());
    // The loop hands the answer to the codec and returns the slot: the reader
    // has not read, so the write has not ended, and the reserve stays.
    let ((), answer, slot) = finished.into_answer();
    drop(slot);
    assert_eq!(jobs.slots.read.available_permits(), BOUND);
    assert_eq!(
        jobs.responses.free(),
        2 * MIB - largest(),
        "the reserve left with the slot"
    );
    assert_eq!(jobs.responses.held_by(Some(prefix(1))), largest());
    // The write ends, or the library drops the future of a stream that timed
    // out: the answer is dropped, and the budget and the share are whole.
    drop(answer);
    assert_eq!(jobs.responses.free(), 2 * MIB);
    assert_eq!(jobs.responses.held_by(Some(prefix(1))), 0);
}

#[test]
fn one_prefix_cannot_hold_more_than_its_share() {
    // 16 MiB: the global budget holds sixteen answers, the share of a prefix an
    // eighth of it (2 MiB), which is one largest answer and not two.
    let budget = ResponseBudget::new(&MailboxBudgets::new(128, 16).unwrap());
    let first = budget.try_reserve(Some(prefix(1)), &get()).unwrap();
    assert!(
        budget.try_reserve(Some(prefix(1)), &get()).is_none(),
        "a second answer of the same prefix is over its share"
    );
    // Another prefix is served: the budget has room, only the first is capped.
    let second = budget.try_reserve(Some(prefix(2)), &get()).unwrap();
    // A small answer of the full prefix still fits what is left of its share.
    assert!(
        budget
            .try_reserve(Some(prefix(1)), &register_request())
            .is_some()
    );
    drop((first, second));
    assert_eq!(budget.free(), 16 * MIB);
    assert_eq!(budget.held_by(Some(prefix(1))), 0);
    assert_eq!(budget.held_by(Some(prefix(2))), 0);
}

#[test]
fn a_prefix_keeps_its_hold_when_a_smaller_answer_of_it_drops_and_leaves_no_entry_after() {
    let budget = ResponseBudget::new(&MailboxBudgets::new(128, 16).unwrap());
    assert_eq!(budget.tracked_prefixes(), 0);
    let large = budget.try_reserve(Some(prefix(1)), &get()).unwrap();
    let small = budget
        .try_reserve(Some(prefix(1)), &register_request())
        .unwrap();
    let other = budget.try_reserve(Some(prefix(2)), &get()).unwrap();
    assert_eq!(budget.tracked_prefixes(), 2);
    assert_eq!(
        budget.held_by(Some(prefix(1))),
        largest() + MAX_SMALL_RESPONSE_BYTES as u64
    );
    // The small answer drops: the prefix still holds the large one, and its
    // entry stays.
    drop(small);
    assert_eq!(budget.held_by(Some(prefix(1))), largest());
    assert_eq!(budget.tracked_prefixes(), 2);
    // The last answer of a prefix drops: its entry is removed, not left at 0.
    drop(large);
    assert_eq!(budget.held_by(Some(prefix(1))), 0);
    assert_eq!(budget.tracked_prefixes(), 1);
    drop(other);
    assert_eq!(budget.tracked_prefixes(), 0, "the table does not grow");
}

#[test]
fn a_hold_debug_names_the_bytes_of_both_reserves_and_nothing_else() {
    let budget = ResponseBudget::new(&MailboxBudgets::new(128, 16).unwrap());
    let hold = budget.try_reserve(Some(prefix(1)), &get()).unwrap();
    let bytes = largest();
    assert_eq!(
        format!("{hold:?}"),
        format!(
            "ResponseHold {{ _global: Reserve {{ bytes: {bytes}, .. }}, \
             _share: ShareReserve {{ bytes: {bytes}, .. }} }}"
        )
    );
}

#[test]
fn a_caller_without_source_prefix_is_held_to_the_shared_share() {
    let budget = ResponseBudget::new(&MailboxBudgets::new(128, 16).unwrap());
    let first = budget.try_reserve(None, &get()).unwrap();
    // Every caller without a prefix shares one bucket: never "no limit".
    assert!(budget.try_reserve(None, &get()).is_none());
    assert!(budget.try_reserve(Some(prefix(1)), &get()).is_some());
    drop(first);
    assert!(budget.try_reserve(None, &get()).is_some());
}

#[test]
fn a_reserve_the_global_budget_grants_and_the_share_refuses_goes_back() {
    // The share is one largest answer and the global budget holds many: the
    // second answer of a prefix passes the first check and fails the second.
    let budget = ResponseBudget::new(&MailboxBudgets::new(128, 16).unwrap());
    let _first = budget.try_reserve(Some(prefix(1)), &get()).unwrap();
    let free = budget.free();
    assert!(budget.try_reserve(Some(prefix(1)), &get()).is_none());
    assert_eq!(budget.free(), free, "the global reserve was rolled back");
}

#[tokio::test]
async fn the_response_reserve_is_returned_after_an_answer_a_panic_and_a_refusal() {
    let mut jobs = jobs_with_response_budget(2);
    // An answer.
    let slot = jobs.slots.try_take(JobClass::Read).unwrap();
    let hold = jobs.responses.try_reserve(Some(prefix(1)), &get()).unwrap();
    jobs.spawn(slot, hold, (), || Response::Get { blobs: Vec::new() });
    let finished = jobs.next_finished().await.unwrap();
    assert_eq!(jobs.responses.free(), 2 * MIB - largest());
    drop(finished);
    assert_eq!(jobs.responses.free(), 2 * MIB, "after an answer");

    // A job that panics is answered INTERNAL and its reserve returns too.
    let slot = jobs.slots.try_take(JobClass::Read).unwrap();
    let hold = jobs.responses.try_reserve(Some(prefix(1)), &get()).unwrap();
    jobs.spawn(slot, hold, (), || panic!("a store broke an invariant"));
    let finished = jobs.next_finished().await.unwrap();
    assert_eq!(finished.response, Response::Error(ErrorCode::Internal));
    drop(finished);
    assert_eq!(jobs.responses.free(), 2 * MIB, "after a panic");

    // A class that is full takes no reserve at all.
    let _held: Vec<_> = (0..BOUND)
        .map(|_| jobs.slots.try_take(JobClass::Read).unwrap())
        .collect();
    jobs.start_unreserved(&caller(Some(prefix(1))), get(), (), Instant::now());
    assert_eq!(jobs.responses.free(), 2 * MIB, "class full");
    assert_eq!(jobs.drops.counts(), (0, 1));
    assert_eq!(jobs.drops.over_budget_count(), 0);
}

/// A read reserve of one largest request.
fn read_reserve(budget: &Arc<ByteBudget>) -> Reserve {
    budget.try_acquire(MAX_REQUEST_BYTES).unwrap()
}

#[tokio::test]
async fn the_read_reserve_returns_with_the_request_on_every_path_of_start() {
    let read = ByteBudget::new(MAX_REQUEST_BYTES as u64);
    let now = Instant::now();

    // Not served: no service, the request is dropped on the spot.
    let mut jobs = MailboxJobs::<()>::none(&limits(), &budgets(), limiter(64));
    jobs.start(
        &caller(Some(prefix(1))),
        a_put(),
        Some(read_reserve(&read)),
        (),
        now,
    );
    assert_eq!(read.free(), MAX_REQUEST_BYTES as u64, "not served");

    // A `Register` over the rate of its prefix.
    let mut jobs = jobs_with(1);
    jobs.start_unreserved(&caller(Some(prefix(1))), register_request(), (), now);
    jobs.start(
        &caller(Some(prefix(1))),
        register_request(),
        Some(read_reserve(&read)),
        (),
        now,
    );
    assert_eq!(read.free(), MAX_REQUEST_BYTES as u64, "over the rate");

    // The class is full.
    let mut jobs = jobs_with(64);
    let _held: Vec<_> = (0..BOUND)
        .map(|_| jobs.slots.try_take(JobClass::Write).unwrap())
        .collect();
    jobs.start(
        &caller(Some(prefix(1))),
        a_put(),
        Some(read_reserve(&read)),
        (),
        now,
    );
    assert_eq!(read.free(), MAX_REQUEST_BYTES as u64, "class full");

    // No room for the answer.
    let mut jobs = jobs_with_response_budget(2);
    let _other = jobs.responses.try_reserve(Some(prefix(2)), &get()).unwrap();
    jobs.start(
        &caller(Some(prefix(1))),
        get(),
        Some(read_reserve(&read)),
        (),
        now,
    );
    assert_eq!(
        read.free(),
        MAX_REQUEST_BYTES as u64,
        "over the response budget"
    );

    // A job: the reserve is held for as long as the request is, and goes when
    // the job is done with it.
    let mut jobs = jobs_with(64);
    jobs.start(
        &caller(Some(prefix(1))),
        a_put(),
        Some(read_reserve(&read)),
        (),
        now,
    );
    let finished = jobs.next_finished().await.unwrap();
    assert_eq!(read.free(), MAX_REQUEST_BYTES as u64, "after the job");
    drop(finished);
}

/// Jobs that serve, with the `Register` burst of `register_burst`.
fn jobs_with(register_burst: u32) -> MailboxJobs<()> {
    let mut jobs = jobs(register_burst);
    jobs.serve(service());
    jobs
}

#[tokio::test]
async fn over_budget_requests_are_counted_in_the_summary_and_write_no_line_of_their_own() {
    let mut jobs = jobs_with_response_budget(2);
    let _other = jobs.responses.try_reserve(Some(prefix(2)), &get()).unwrap();
    let capture = Capture::default();
    // `trace` shows every level: a refusal must write nothing at all. The test
    // runs on one thread, so the guard covers the awaits.
    let guard = tracing::subscriber::set_default(subscriber(capture.clone(), Some("trace")));
    for _ in 0..40 {
        jobs.start_unreserved(&caller(Some(prefix(1))), get(), (), Instant::now());
        // The loop takes the answer, which returns the slot of the refusal.
        drop(jobs.next_finished().await.unwrap());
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
    log_forms::assert_no_leaks(&output, &[Watched::given("a peer id", &["12D3Koo"])]);
}

/// Reserves a `Get` answer for each of `sources`, `rounds` times each, and returns the holds
/// that were granted.
fn reserve_gets(
    budget: &ResponseBudget,
    sources: &[SourceKeys],
    rounds: usize,
) -> Vec<crate::node::mailbox_budget::ResponseHold> {
    (0..rounds)
        .flat_map(|_| sources)
        .filter_map(|source| budget.try_reserve(Some(*source), &get()))
        .collect()
}

#[test]
fn forty_base_prefixes_of_one_site_hold_the_site_share_of_the_response_budget() {
    // 128 MiB: a base prefix and its /48 hold 16 MiB, its /32 64 MiB.
    let budget = ResponseBudget::new(&MailboxBudgets::new(128, 128).unwrap());
    let one_site: Vec<_> = (0..40)
        .map(|subnet| native_source(0x2001, 0x0db8, 1, subnet))
        .collect();

    let held = reserve_gets(&budget, &one_site, 1);

    let site_share = 16 * MIB;
    assert_eq!(
        held.len() as u64,
        site_share / largest(),
        "25 of 40 refused"
    );
    assert!(
        budget
            .try_reserve(Some(native_source(0x2001, 0x0db8, 2, 0)), &get())
            .is_some(),
        "another /48 is served"
    );
}

#[test]
fn many_sites_of_one_allocation_hold_the_allocation_share_of_the_response_budget() {
    let budget = ResponseBudget::new(&MailboxBudgets::new(128, 128).unwrap());
    // Forty sites, two answers each: no /48 reaches 16 MiB, the /32 reaches 64 MiB.
    let sites: Vec<_> = (0..40)
        .map(|site| native_source(0x2001, 0x0db8, site, 0))
        .collect();

    let held = reserve_gets(&budget, &sites, 2);

    assert_eq!(held.len() as u64, 64 * MIB / largest(), "17 of 80 refused");
    assert!(
        budget
            .try_reserve(Some(native_source(0x2001, 0x0db9, 0, 0)), &get())
            .is_some(),
        "another /32 is served"
    );
}

#[test]
fn a_mailbox_answer_gives_back_every_level_and_a_refusal_charges_none() {
    let budget = ResponseBudget::new(&MailboxBudgets::new(128, 128).unwrap());
    let sites: Vec<_> = (0..40)
        .map(|site| native_source(0x2001, 0x0db8, site, 0))
        .collect();
    let held = reserve_gets(&budget, &sites, 2);
    let tables = budget.table_sizes();
    // The first round gives each of the 40 sites one answer; the /32 table has one entry.
    assert_eq!(tables, [40, 40, 1]);
    assert!(tables[1] <= tables[0] && tables[2] <= tables[0]);

    let refused = budget.try_reserve(Some(native_source(0x2001, 0x0db8, 40, 0)), &get());
    assert!(refused.is_none());
    assert_eq!(budget.table_sizes(), tables, "a refusal adds no entry");
    assert_eq!(budget.free(), 128 * MIB - held.len() as u64 * largest());

    drop(held);
    assert_eq!(budget.table_sizes(), [0, 0, 0]);
    assert_eq!(budget.free(), 128 * MIB);
}
