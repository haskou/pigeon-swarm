// SPDX-License-Identifier: AGPL-3.0-only
//! The gate in front of the signature checks of received records (spec 4.5,
//! holder of card PS-397): at most `limit` requests hold a permit, at most
//! `queue` more wait for one in arrival order, and any further request is
//! refused at once without running a signature.
//!
//! **Why here, and concrete.** A gate behind an open trait could be replaced by
//! an implementation that always admits, so the node gets no such trait: the
//! only [`Slot`] comes from a [`VerificationGate`], and each gated entry (for
//! example `VerifiedProfile::verify_gated`) takes `&mut Slot` and calls it after
//! every check that needs no signature and right before the first signature.
//! The entries without a slot keep their signature for the clients and the
//! SDK, which verify what they asked for and hold no shared limit. Both forms of
//! an entry run one body, generic in its error, with a hook called right before
//! the first signature: `|| Ok(())` without a slot, so they cannot drift apart.
//!
//! **One request, one permit.** A slot belongs to one request. Its first call
//! admits or refuses, and the answer stands for the life of the slot: a slot
//! holding a permit never waits again, so a second verification of the same
//! request cannot deadlock against a third request, and a refused slot stays
//! refused, so a request that ignored the refusal cannot go on to wait. The
//! permit returns when the slot drops, on an unwind too.
//!
//! **What the caller keeps in mind.** A wait parks the calling thread on a
//! [`Condvar`], so a slot is for a blocking worker thread and never for an event
//! loop; on `wasm32-unknown-unknown` the standard library has no wait, and the
//! browser client only uses the entries without a slot. Never wait while holding
//! a database reader, writer or transaction: drop or finish with the slot first
//! where the holder asks for it (PS-397, holder note H4).
//!
//! **Fairness.** Requests are served by ticket. A new request takes a free permit
//! only when nobody waits; otherwise it queues, so it cannot pass a waiter that
//! has not woken yet.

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

/// The shared limit on concurrent signature checks of one node. Public data: it
/// holds counts only.
///
/// A node holds exactly one, built from its validated configuration.
#[derive(Debug)]
pub struct VerificationGate {
    limit: usize,
    queue: usize,
    state: Mutex<GateState>,
    /// Signalled when a permit returns or when a waiter takes its turn.
    turn_changed: Condvar,
}

impl VerificationGate {
    /// A gate with `limit` permits and `queue` waiting places. Both sizes are
    /// the node's validated configuration; a size of zero does not exist here,
    /// since a queue of zero would erase the wait queue the user decided (spec
    /// 4.5, decision of 2026-10-24).
    #[must_use]
    pub fn new(limit: NonZeroUsize, queue: NonZeroUsize) -> Self {
        Self {
            limit: limit.get(),
            queue: queue.get(),
            state: Mutex::new(GateState::default()),
            turn_changed: Condvar::new(),
        }
    }

    /// A gate for a test, with any sizes. The node's own function is the one
    /// place that calls [`Self::new`]; tests call this instead. Compiled only
    /// with the `test-support` feature, so it does not resolve in a product build
    /// (`tools/dev/product-artifact-check.sh`).
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn for_tests(limit: NonZeroUsize, queue: NonZeroUsize) -> Self {
        Self::new(limit, queue)
    }

    /// The permits held now, so a test can see that a gate is full. Compiled
    /// only with the `test-support` feature.
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn permits_out_for_tests(&self) -> usize {
        self.lock_state().permits_out
    }

    /// The requests waiting now, so a test can see that a queue is full without
    /// a timing assumption. Compiled only with the `test-support` feature.
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn queued_for_tests(&self) -> usize {
        self.lock_state().queued
    }

    /// The slot of one request. It holds nothing until a gated entry reaches its
    /// first signature, so a request refused before that costs no permit.
    #[must_use]
    pub const fn slot(&self) -> Slot<'_> {
        Slot {
            gate: self,
            admission: Admission::NotAsked,
        }
    }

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
    gate: &'gate VerificationGate,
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
    gate: &'gate VerificationGate,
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

#[cfg(test)]
mod tests;
