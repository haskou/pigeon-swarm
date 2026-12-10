// SPDX-License-Identifier: AGPL-3.0-only
//! The gate in front of the signature checks of received records (spec 4.5): at
//! most `limit` requests hold a permit, at most `queue` more wait in arrival
//! order, and any further request is refused at once without running a
//! signature.
//!
//! The gate is concrete, never an open trait: the only [`Slot`] comes from a
//! [`VerificationGate`], and each gated entry takes `&mut Slot` right before
//! its first signature; both forms of an entry run one body. One request, one
//! permit: a slot's first answer stands for its life, and the permit returns
//! when it drops, on an unwind too. A wait parks the thread on a [`Condvar`]:
//! never on an event loop, never while holding a database reader, writer or
//! transaction; the browser uses the entries without a slot. Requests are
//! served by ticket.
//!
//! A gate is built by the owner of the gate, once: [`VerificationGate::new`]
//! consumes the [`GateOwner::Charter`] that only the owning crate can make, so
//! no other code builds a gate of that owner. Reasons: ADR 0014 section 2.6.3,
//! `signature_gate.rs`.

use std::fmt;
use std::marker::PhantomData;
use std::num::NonZeroUsize;
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};

use crate::error::{DirectoryError, RecordError};

/// The answer of a gated entry: the entry's own refusal, or a full gate.
///
/// [`Gated::Busy`] means no signature ran and nothing about the record was
/// decided, so it must never be answered like an invalid or stale record: the
/// node drops such a request unanswered (spec 4.5). Public data.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Gated<E> {
    /// The entry refused the record, as the entry without a slot does.
    Refused(E),
    /// Every permit is out and the queue is full.
    Busy,
}

impl From<RecordError> for Gated<RecordError> {
    fn from(refusal: RecordError) -> Self {
        Self::Refused(refusal)
    }
}

impl From<DirectoryError> for Gated<DirectoryError> {
    fn from(refusal: DirectoryError) -> Self {
        Self::Refused(refusal)
    }
}

/// What a gate counts, always read and changed under its lock.
#[derive(Debug, Default)]
struct GateState {
    /// Permits held now; never above the limit.
    permits_out: usize,
    /// Requests waiting now; never above the queue size.
    queued: usize,
    /// The ticket that takes the next permit. The ticket of a new waiter is this
    /// value plus `queued`; only equality matters, so wrapping is harmless.
    now_serving: usize,
}

/// The crate that owns a gate. Its [`Charter`](GateOwner::Charter) is a linear
/// token that the owner makes once and [`VerificationGate::new`] consumes, so a
/// gate of this owner exists once per charter and no other code can build one
/// (ADR 0014 section 2.6.3).
pub trait GateOwner {
    /// The proof of ownership: the owner gives it no `Clone`, `Copy`, `Default`
    /// or public constructor, and makes it in one place.
    type Charter;
}

/// The permits, the queue and their counts, whatever the owner. A [`Slot`] and a
/// permit refer to it, so they carry no owner type.
#[derive(Debug)]
struct GateCore {
    limit: usize,
    queue: usize,
    state: Mutex<GateState>,
    /// Signalled when a permit returns or when a waiter takes its turn.
    turn_changed: Condvar,
}

/// The shared limit on concurrent signature checks of one node. Public data: it
/// holds counts only.
///
/// A node holds exactly one, built from its validated configuration and the
/// charter of its owner `O`.
pub struct VerificationGate<O: GateOwner> {
    core: GateCore,
    owner: PhantomData<fn() -> O>,
}

impl<O: GateOwner> fmt::Debug for VerificationGate<O> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VerificationGate")
            .field("core", &self.core)
            .finish()
    }
}

impl<O: GateOwner> VerificationGate<O> {
    /// A gate with `limit` permits and `queue` waiting places, for the owner
    /// whose `charter` this consumes. Both sizes are the node's validated
    /// configuration; a size of zero does not exist here, since a queue of zero
    /// would erase the wait queue that was decided (spec 4.5, decision of
    /// 2026-10-24).
    #[must_use]
    pub fn new(charter: O::Charter, limit: NonZeroUsize, queue: NonZeroUsize) -> Self {
        drop(charter);
        Self::of_sizes(limit, queue)
    }

    /// A gate for a test, with any sizes and no charter. Compiled only with the
    /// `test-support` feature, so it does not resolve in a product build
    /// (`tools/dev/product-artifact-check.sh`).
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn for_tests(limit: NonZeroUsize, queue: NonZeroUsize) -> Self {
        Self::of_sizes(limit, queue)
    }

    fn of_sizes(limit: NonZeroUsize, queue: NonZeroUsize) -> Self {
        Self {
            core: GateCore {
                limit: limit.get(),
                queue: queue.get(),
                state: Mutex::new(GateState::default()),
                turn_changed: Condvar::new(),
            },
            owner: PhantomData,
        }
    }

    /// The permits held now, so a test can see that a gate is full. Compiled
    /// only with the `test-support` feature.
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn permits_out_for_tests(&self) -> usize {
        self.core.lock_state().permits_out
    }

    /// The requests waiting now, so a test can see that a queue is full without
    /// a timing assumption. Compiled only with the `test-support` feature.
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn queued_for_tests(&self) -> usize {
        self.core.lock_state().queued
    }

    /// The slot of one request. It holds nothing until a gated entry reaches its
    /// first signature, so a request refused before that costs no permit.
    #[must_use]
    pub const fn slot(&self) -> Slot<'_> {
        Slot {
            gate: &self.core,
            admission: Admission::NotAsked,
        }
    }
}

impl GateCore {
    /// A permit at once, a permit after waiting in the queue, or `None` when the
    /// queue is full.
    fn take_permit(&self) -> Option<Permit<'_>> {
        let mut state = self.lock_state();
        if state.queued == 0 && state.permits_out < self.limit {
            state.permits_out += 1;
            return Some(Permit { gate: self });
        }
        if state.queued >= self.queue {
            return None;
        }
        let ticket = state.now_serving.wrapping_add(state.queued);
        state.queued += 1;
        // Not `Condvar::wait_while`: on a poisoned lock it returns at the first
        // wake without checking again, which would serve this waiter past the
        // limit and out of its turn.
        while state.now_serving != ticket || state.permits_out >= self.limit {
            state = self
                .turn_changed
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
        state.now_serving = state.now_serving.wrapping_add(1);
        state.queued -= 1;
        state.permits_out += 1;
        // The next ticket may have a free permit too: two permits can return
        // before the first waiter runs.
        self.turn_changed.notify_all();
        Some(Permit { gate: self })
    }

    /// The counts. No code panics under this lock, so a poisoned lock holds
    /// correct counts; recovering it also keeps a permit's drop from panicking
    /// during an unwind, which would abort the process. A waiter recovers it the
    /// same way in [`Self::take_permit`] and checks its turn again after every
    /// wake, so poison alone neither serves a waiter nor passes the limit.
    fn lock_state(&self) -> MutexGuard<'_, GateState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// One held permit. It returns to its gate on drop, an unwind included.
struct Permit<'gate> {
    gate: &'gate GateCore,
}

impl Drop for Permit<'_> {
    fn drop(&mut self) {
        let mut state = self.gate.lock_state();
        state.permits_out = state.permits_out.saturating_sub(1);
        self.gate.turn_changed.notify_all();
    }
}

/// How the one question a slot may ask was answered.
enum Admission<'gate> {
    /// No gated entry reached a signature yet.
    NotAsked,
    /// The slot holds a permit until it drops. The permit is only held for its
    /// drop.
    Holding { _permit: Permit<'gate> },
    /// The gate was full; the request ends without a signature.
    Refused,
}

/// One request's place at a [`VerificationGate`]. Only a gate makes one and
/// only this crate's gated entries use it, so no other crate can make an entry
/// run without asking the gate.
pub struct Slot<'gate> {
    gate: &'gate GateCore,
    admission: Admission<'gate>,
}

impl Slot<'_> {
    /// Called once by a gated entry, right before its first signature.
    pub(crate) fn before_signature<E>(&mut self) -> Result<(), Gated<E>> {
        #[cfg(test)]
        calls::record();
        match self.admission {
            Admission::Holding { .. } => Ok(()),
            Admission::Refused => Err(Gated::Busy),
            Admission::NotAsked => {
                if let Some(permit) = self.gate.take_permit() {
                    self.admission = Admission::Holding { _permit: permit };
                    Ok(())
                } else {
                    self.admission = Admission::Refused;
                    Err(Gated::Busy)
                }
            }
        }
    }
}

/// The counting seam of the unit tests: what work this thread had done each
/// time a gated entry asked its slot, so a test can show the order of the gate
/// and the signatures directly.
#[cfg(test)]
pub(crate) mod calls {
    use std::cell::RefCell;

    use crate::work_count::{self, WorkCounts};

    thread_local! {
        static CALLS: RefCell<Vec<WorkCounts>> = const { RefCell::new(Vec::new()) };
    }

    /// Takes the work counted so far, which [`take`] returns with the call.
    pub(super) fn record() {
        let done_before = work_count::take();
        CALLS.with(|calls| calls.borrow_mut().push(done_before));
    }

    /// One entry per call since the last `take`, with the work counted before
    /// that call. The caller resets `work_count` before the step under test.
    pub(crate) fn take() -> Vec<WorkCounts> {
        CALLS.with(RefCell::take)
    }
}

/// The owner of the gates of the unit tests.
#[cfg(test)]
pub(crate) struct TestOwner;

#[cfg(test)]
impl GateOwner for TestOwner {
    type Charter = ();
}

/// A gate of the unit tests.
#[cfg(test)]
pub(crate) type TestGate = VerificationGate<TestOwner>;

#[cfg(test)]
mod tests;
