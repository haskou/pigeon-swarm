// SPDX-License-Identifier: AGPL-3.0-only
//! The answer of a call that a test gives later.

use std::cell::RefCell;
use std::rc::Rc;
use std::task::{Poll, Waker};

use crate::port::first_run::PortFuture;

/// The answer, and who waits for it.
struct Slot<T> {
    answer: Option<T>,
    waker: Option<Waker>,
}

/// The answer of one call at a time. Clones share it.
pub(super) struct Later<T>(Rc<RefCell<Slot<T>>>);

impl<T> Clone for Later<T> {
    fn clone(&self) -> Self {
        Self(Rc::clone(&self.0))
    }
}

impl<T> Default for Later<T> {
    fn default() -> Self {
        Self(Rc::new(RefCell::new(Slot {
            answer: None,
            waker: None,
        })))
    }
}

impl<T: 'static> Later<T> {
    /// Gives the answer, and wakes the call that waits for it.
    pub(super) fn give(&self, answer: T) {
        let waker = {
            let mut slot = self.0.borrow_mut();
            slot.answer = Some(answer);
            slot.waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    /// The call: it ends once the answer was given.
    pub(super) fn answer(&self) -> PortFuture<T> {
        let slot = Rc::clone(&self.0);
        Box::pin(std::future::poll_fn(move |context| {
            let mut slot = slot.borrow_mut();
            if let Some(answer) = slot.answer.take() {
                return Poll::Ready(answer);
            }
            slot.waker = Some(context.waker().clone());
            Poll::Pending
        }))
    }
}
