// SPDX-License-Identifier: AGPL-3.0-only
//! The gate alone: permits, queue, order and return of a permit. The gated
//! entries, with real records and real signatures, are in
//! `identity_records/gated_tests.rs`. A right gate passes every test at any
//! speed: a waiter is seen through the gate's own counts, [`HANG_GUARD`] and
//! [`HANG_POLLS`] only end a wait that would never end, and [`SETTLE`] and
//! [`WAKE_RENEWAL_POLLS`] only give a wrong gate the time to show itself.

use std::num::NonZeroUsize;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Barrier;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::Duration;

use super::*;

/// The longest a wait for a waiter lasts. It stays well under the 20 s that a
/// mutant run gives a test run, so a gate that never shows its waiter fails
/// the test instead of hanging the run.
const HANG_GUARD: Duration = Duration::from_secs(5);

/// The pause between two looks at the gate. The waits that look at the gate
/// count looks instead of reading a clock (`clippy.toml` bans `Instant`);
/// [`HANG_POLLS`] looks are [`HANG_GUARD`].
const POLL: Duration = Duration::from_millis(1);
const HANG_POLLS: u32 = 5_000;

/// How long a test watches for a waiter that must not be served. On a slow
/// machine a wrong gate can pass unseen; a right gate never fails on it.
const SETTLE: Duration = Duration::from_millis(200);

/// How many looks (100 ms) a single wake gets to serve a waiter before the test
/// wakes again: the wake can reach the waiter whose turn has not come (see
/// [`wake_until_one_of_two_waiters_is_served`]).
const WAKE_RENEWAL_POLLS: u32 = 100;

/// Rounds of the two-waiter test. A waiter is counted in the queue just before it
/// parks, so in one round the second waiter may still be awake when the first is
/// served and need no wake from it; a round where it sleeps shows the fault.
const CHAIN_WAKE_ROUNDS: usize = 20;

fn size(value: usize) -> NonZeroUsize {
    NonZeroUsize::new(value).expect("a size above zero")
}

fn gate(limit: usize, queue: usize) -> TestGate {
    TestGate::for_tests(size(limit), size(queue))
}

fn ask(slot: &mut Slot<'_>) -> Result<(), Gated<()>> {
    slot.before_signature()
}

/// A slot that holds a permit.
fn holding(gate: &TestGate) -> Slot<'_> {
    let mut slot = gate.slot();
    ask(&mut slot).expect("a permit is free");
    slot
}

fn wait_until(what: &str, condition: impl Fn() -> bool) {
    for _ in 0..HANG_POLLS {
        if condition() {
            return;
        }
        thread::sleep(POLL);
    }
    panic!("never happened: {what}");
}

/// A request on its own thread: it takes a permit, says so on `served`, and keeps
/// the permit until the returned handle drops, on a failing test's unwind too.
fn spawn_holding_request<'scope>(
    scope: &'scope thread::Scope<'scope, '_>,
    gate: &'scope TestGate,
    served: mpsc::Sender<()>,
) -> mpsc::Sender<()> {
    let (release, released) = mpsc::channel::<()>();
    scope.spawn(move || {
        let slot = holding(gate);
        served.send(()).expect("the test listens");
        let _ = released.recv();
        drop(slot);
    });
    release
}

/// Frees the permits that a test forgot, only when the test fails, so the
/// waiters that wait for them are served and the thread scope can join.
struct FreeForgottenPermitsOnUnwind<'gate>(&'gate TestGate);

impl Drop for FreeForgottenPermitsOnUnwind<'_> {
    fn drop(&mut self) {
        if thread::panicking() {
            self.0.core.lock_state().permits_out = 0;
            self.0.core.turn_changed.notify_all();
        }
    }
}

/// Poisons the lock of `gate`, as a panic under it would.
fn poison(gate: &TestGate) {
    let poisoned = catch_unwind(AssertUnwindSafe(|| {
        let _state = gate.core.lock_state();
        panic!("poisons the lock");
    }));
    assert!(poisoned.is_err());
}

/// Three requests queue behind one permit in arrival order, `before_the_return`
/// runs, the permit returns, and the answer is the order they were served in.
fn serving_order_of_three_waiters(before_the_return: impl FnOnce(&TestGate)) -> Vec<usize> {
    let gate = gate(1, 3);
    let holder = holding(&gate);
    let (served, serving_order) = mpsc::channel();
    thread::scope(|scope| {
        for arrival in 1..=3 {
            let served = served.clone();
            let gate = &gate;
            scope.spawn(move || {
                let waiter = holding(gate);
                served.send(arrival).expect("the test listens");
                drop(waiter);
            });
            wait_until("the request queues", || gate.queued_for_tests() == arrival);
        }
        before_the_return(&gate);
        drop(holder);
        (0..3)
            .map(|_| serving_order.recv_timeout(HANG_GUARD).expect("served"))
            .collect()
    })
}

/// One wake for two sleeping waiters, renewed only while neither was served: the
/// wake may reach the waiter whose turn has not come, which goes back to sleep. A
/// wake sent after the first waiter was served would hide the fault this drives.
fn wake_until_one_of_two_waiters_is_served(gate: &TestGate) {
    for _ in 0..HANG_POLLS / WAKE_RENEWAL_POLLS {
        gate.core.turn_changed.notify_one();
        for _ in 0..WAKE_RENEWAL_POLLS {
            if gate.queued_for_tests() < 2 {
                return;
            }
            thread::sleep(POLL);
        }
    }
    panic!("no waiter was ever served");
}

/// Both permits are free and both waiters asleep, as when two permits return
/// before the first waiter runs. One wake reaches the first waiter, and nobody
/// returns a permit afterwards, so only the first waiter can wake the second.
fn one_wake_serves_two_waiters() {
    let gate = gate(2, 2);
    std::mem::forget(holding(&gate));
    std::mem::forget(holding(&gate));
    let (served, was_served) = mpsc::channel();
    thread::scope(|scope| {
        let _free_on_failure = FreeForgottenPermitsOnUnwind(&gate);
        let first = spawn_holding_request(scope, &gate, served.clone());
        wait_until("the first waiter queues", || gate.queued_for_tests() == 1);
        let second = spawn_holding_request(scope, &gate, served.clone());
        wait_until("the second waiter queues", || gate.queued_for_tests() == 2);
        gate.core.lock_state().permits_out = 0;
        wake_until_one_of_two_waiters_is_served(&gate);
        for _ in 0..2 {
            was_served
                .recv_timeout(HANG_GUARD)
                .expect("each waiter is served, with no permit returned");
        }
        assert_eq!(gate.permits_out_for_tests(), 2);
        assert_eq!(gate.queued_for_tests(), 0);
        drop((first, second));
    });
}

#[test]
fn a_gate_prints_its_sizes_whatever_its_owner() {
    let printed = format!("{:?}", gate(2, 3));

    assert!(
        printed.starts_with("VerificationGate { core: GateCore { limit: 2, queue: 3,"),
        "{printed}"
    );
}

#[test]
fn a_request_below_the_limit_gets_a_permit_at_once() {
    let gate = gate(2, 1);
    let first = holding(&gate);
    assert_eq!(gate.permits_out_for_tests(), 1);
    let second = holding(&gate);
    assert_eq!(gate.permits_out_for_tests(), 2);
    assert_eq!(gate.queued_for_tests(), 0);
    drop((first, second));
    assert_eq!(gate.permits_out_for_tests(), 0);
}

#[test]
fn a_request_at_the_limit_waits_and_is_served_when_a_permit_returns() {
    let gate = gate(1, 1);
    let holder = holding(&gate);
    let (served, was_served) = mpsc::channel();
    thread::scope(|scope| {
        scope.spawn(|| {
            let waiter = holding(&gate);
            served.send(()).expect("the test listens");
            drop(waiter);
        });
        wait_until("the request queues", || gate.queued_for_tests() == 1);
        assert!(was_served.try_recv().is_err(), "served with no free permit");
        assert_eq!(gate.permits_out_for_tests(), 1);
        drop(holder);
        was_served.recv_timeout(HANG_GUARD).expect("served");
    });
    assert_eq!(gate.queued_for_tests(), 0);
    assert_eq!(gate.permits_out_for_tests(), 0);
}

#[test]
fn the_last_place_in_the_queue_waits() {
    let gate = gate(1, 2);
    let holder = holding(&gate);
    thread::scope(|scope| {
        for place in 1..=2 {
            scope.spawn(|| drop(holding(&gate)));
            wait_until("the request queues", || gate.queued_for_tests() == place);
        }
        drop(holder);
    });
    assert_eq!(gate.permits_out_for_tests(), 0);
}

#[test]
fn the_request_after_the_last_place_is_refused_at_once() {
    let gate = gate(1, 1);
    let holder = holding(&gate);
    let (answered, answer) = mpsc::channel();
    thread::scope(|scope| {
        scope.spawn(|| drop(holding(&gate)));
        wait_until("the queue fills", || gate.queued_for_tests() == 1);
        // On a thread of its own: a gate that wrongly parks this request fails
        // the test through the guard instead of hanging it.
        scope.spawn(|| {
            let mut late = gate.slot();
            answered.send(ask(&mut late)).expect("the test listens");
        });
        let refused_at_once = answer.recv_timeout(HANG_GUARD);
        let queued = gate.queued_for_tests();
        let permits_out = gate.permits_out_for_tests();
        drop(holder);
        assert_eq!(refused_at_once, Ok(Err(Gated::Busy)));
        assert_eq!(queued, 1, "a refusal takes no place");
        assert_eq!(permits_out, 1, "a refusal takes no permit");
    });
}

#[test]
fn waiters_are_served_in_arrival_order() {
    assert_eq!(serving_order_of_three_waiters(|_| ()), [1, 2, 3]);
}

#[test]
fn a_served_waiter_counts_against_the_limit() {
    let gate = gate(1, 1);
    let holder = holding(&gate);
    let (served, was_served) = mpsc::channel();
    thread::scope(|scope| {
        let waiter = spawn_holding_request(scope, &gate, served.clone());
        wait_until("the waiter queues", || gate.queued_for_tests() == 1);
        drop(holder);
        was_served.recv_timeout(HANG_GUARD).expect("served");
        assert_eq!(gate.permits_out_for_tests(), 1, "the waiter holds it");
        assert_eq!(gate.queued_for_tests(), 0);
        let newcomer = spawn_holding_request(scope, &gate, served);
        wait_until("the newcomer queues", || gate.queued_for_tests() == 1);
        assert!(was_served.try_recv().is_err(), "a second permit went out");
        assert_eq!(gate.permits_out_for_tests(), 1);
        drop(waiter);
        was_served.recv_timeout(HANG_GUARD).expect("served in turn");
        drop(newcomer);
    });
    assert_eq!(gate.permits_out_for_tests(), 0);
}

#[test]
fn a_served_waiter_wakes_the_next_waiter_when_another_permit_is_free() {
    for _ in 0..CHAIN_WAKE_ROUNDS {
        one_wake_serves_two_waiters();
    }
}

#[test]
fn a_panic_in_a_verification_gives_its_permit_back() {
    let gate = gate(1, 1);
    let unwound = catch_unwind(AssertUnwindSafe(|| {
        let _slot = holding(&gate);
        assert_eq!(gate.permits_out_for_tests(), 1);
        panic!("a verification panics while its slot holds the permit");
    }));
    assert!(unwound.is_err());
    assert_eq!(gate.permits_out_for_tests(), 0);
    drop(holding(&gate));
}

#[test]
fn a_new_request_does_not_pass_a_waiter_when_a_permit_is_free() {
    let gate = gate(1, 2);
    let holder = holding(&gate);
    let (served, serving_order) = mpsc::channel();
    thread::scope(|scope| {
        let first = served.clone();
        let gate = &gate;
        scope.spawn(move || {
            let waiter = holding(gate);
            first.send("waiter").expect("the test listens");
            drop(waiter);
        });
        wait_until("the waiter queues", || gate.queued_for_tests() == 1);
        // The moment after a permit returned and before the waiter woke: the
        // permit is free, the waiter still sleeps, no signal has been sent.
        std::mem::forget(holder);
        gate.core.lock_state().permits_out = 0;
        scope.spawn(move || {
            let newcomer = holding(gate);
            served.send("newcomer").expect("the test listens");
            drop(newcomer);
        });
        wait_until("the newcomer queues", || gate.queued_for_tests() == 2);
        assert!(serving_order.try_recv().is_err(), "the newcomer went first");
        gate.core.turn_changed.notify_all();
        let order: Vec<&str> = (0..2)
            .map(|_| serving_order.recv_timeout(HANG_GUARD).expect("served"))
            .collect();
        assert_eq!(order, ["waiter", "newcomer"]);
    });
}

#[test]
fn a_slot_asks_once_and_keeps_its_permit_for_later_signatures() {
    let gate = gate(1, 1);
    let mut slot = holding(&gate);
    assert_eq!(ask(&mut slot), Ok(()));
    assert_eq!(ask(&mut slot), Ok(()), "never waits for a second permit");
    assert_eq!(gate.permits_out_for_tests(), 1);
    assert_eq!(gate.queued_for_tests(), 0);
}

#[test]
fn a_refused_slot_stays_refused_after_a_permit_returns() {
    let gate = gate(1, 1);
    let holder = holding(&gate);
    thread::scope(|scope| {
        scope.spawn(|| drop(holding(&gate)));
        wait_until("the queue fills", || gate.queued_for_tests() == 1);
        let mut late = gate.slot();
        assert_eq!(ask(&mut late), Err(Gated::Busy));
        drop(holder);
        wait_until("the queue empties", || gate.queued_for_tests() == 0);
        wait_until("the permit returns", || gate.permits_out_for_tests() == 0);
        assert_eq!(ask(&mut late), Err(Gated::Busy));
        assert_eq!(gate.permits_out_for_tests(), 0);
    });
}

#[test]
fn a_slot_that_never_reached_a_signature_holds_nothing() {
    let gate = gate(1, 1);
    let unasked = gate.slot();
    assert_eq!(gate.permits_out_for_tests(), 0);
    drop(unasked);
    assert_eq!(gate.permits_out_for_tests(), 0);
}

#[test]
fn a_gate_from_new_has_the_sizes_it_was_given() {
    let gate = TestGate::new((), size(1), size(1));
    let holder = holding(&gate);
    thread::scope(|scope| {
        scope.spawn(|| drop(holding(&gate)));
        wait_until("the queue fills", || gate.queued_for_tests() == 1);
        assert_eq!(ask(&mut gate.slot()), Err(Gated::Busy));
        drop(holder);
    });
}

/// Counts the requests really inside the section a permit guards, not the gate's
/// own counter: a gate that undercounts would pass a test that reads its counter.
#[test]
fn every_waiter_is_served_and_holders_never_pass_the_limit_under_many_requests() {
    const REQUESTS: usize = 64;
    const YIELDS_WHILE_HOLDING: usize = 8;
    let gate = gate(3, REQUESTS);
    let start = Barrier::new(REQUESTS);
    let holders = AtomicUsize::new(0);
    let peak = AtomicUsize::new(0);
    let served = AtomicUsize::new(0);
    thread::scope(|scope| {
        for _ in 0..REQUESTS {
            scope.spawn(|| {
                start.wait();
                let slot = holding(&gate);
                let holding_now = holders.fetch_add(1, Ordering::SeqCst) + 1;
                peak.fetch_max(holding_now, Ordering::SeqCst);
                served.fetch_add(1, Ordering::SeqCst);
                for _ in 0..YIELDS_WHILE_HOLDING {
                    thread::yield_now();
                }
                holders.fetch_sub(1, Ordering::SeqCst);
                drop(slot);
            });
        }
    });
    assert!(peak.load(Ordering::SeqCst) <= 3, "past the limit");
    assert_eq!(served.load(Ordering::SeqCst), REQUESTS);
    assert_eq!(gate.permits_out_for_tests(), 0);
    assert_eq!(gate.queued_for_tests(), 0);
}

#[test]
fn a_poisoned_lock_still_returns_the_permit() {
    let gate = gate(1, 1);
    let slot = holding(&gate);
    poison(&gate);
    drop(slot);
    assert_eq!(gate.permits_out_for_tests(), 0);
}

#[test]
fn a_poisoned_lock_does_not_serve_a_waiter_past_the_limit() {
    let gate = gate(1, 1);
    let holder = holding(&gate);
    let (served, was_served) = mpsc::channel();
    thread::scope(|scope| {
        scope.spawn(|| {
            let waiter = holding(&gate);
            served.send(()).expect("the test listens");
            drop(waiter);
        });
        wait_until("the request queues", || gate.queued_for_tests() == 1);
        poison(&gate);
        gate.core.turn_changed.notify_all();
        let served_early = was_served.recv_timeout(SETTLE);
        let queued = gate.queued_for_tests();
        let permits_out = gate.permits_out_for_tests();
        drop(holder);
        assert_eq!(served_early, Err(RecvTimeoutError::Timeout));
        assert_eq!(queued, 1, "the waiter left the queue");
        assert_eq!(permits_out, 1, "the holder still holds the only permit");
        was_served.recv_timeout(HANG_GUARD).expect("served in turn");
    });
    assert_eq!(gate.queued_for_tests(), 0);
    assert_eq!(gate.permits_out_for_tests(), 0);
}

#[test]
fn a_poisoned_lock_keeps_waiters_in_arrival_order() {
    assert_eq!(serving_order_of_three_waiters(poison), [1, 2, 3]);
}

#[test]
fn a_refusal_converts_into_a_gated_refusal() {
    assert_eq!(
        Gated::from(RecordError::WrongAccount),
        Gated::Refused(RecordError::WrongAccount)
    );
    assert_eq!(
        Gated::from(DirectoryError::WrongAccount),
        Gated::Refused(DirectoryError::WrongAccount)
    );
}
