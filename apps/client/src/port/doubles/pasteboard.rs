// SPDX-License-Identifier: AGPL-3.0-only
//! Test doubles of the two pasteboard ports. No test of a screen or of a model
//! touches a real pasteboard.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Poll, Waker};

use crate::port::first_run::PortFuture;
use crate::port::pasted_seed::PastedSeed;
use crate::port::public_copy::{NotCopied, PublicCopy, PublicPasteboard};
use crate::secret::SecretText;

/// The answer of one copy, and who waits for it.
#[derive(Default)]
struct Slot {
    answer: Option<Result<(), NotCopied>>,
    waker: Option<Waker>,
}

/// A pasteboard that keeps what it was given and answers when the test says so.
#[derive(Default)]
pub(crate) struct PasteboardDouble {
    copied: RefCell<Vec<PublicCopy>>,
    waiting: RefCell<VecDeque<Rc<RefCell<Slot>>>>,
}

impl PasteboardDouble {
    /// What was handed over, in order.
    pub(crate) fn copied(&self) -> Vec<PublicCopy> {
        self.copied.borrow().clone()
    }

    /// Answers the oldest copy that has no answer yet.
    #[track_caller]
    pub(crate) fn answer(&self, answer: Result<(), NotCopied>) {
        let slot = self.waiting.borrow_mut().pop_front().expect("a copy");
        slot.borrow_mut().answer = Some(answer);
        let waker = slot.borrow_mut().waker.take();
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

impl PublicPasteboard for PasteboardDouble {
    fn copy(&self, value: PublicCopy) -> PortFuture<Result<(), NotCopied>> {
        self.copied.borrow_mut().push(value);
        let slot = Rc::new(RefCell::new(Slot::default()));
        self.waiting.borrow_mut().push_back(Rc::clone(&slot));
        Box::pin(std::future::poll_fn(move |context| {
            let mut slot = slot.borrow_mut();
            slot.answer.map_or_else(
                || {
                    slot.waker = Some(context.waker().clone());
                    Poll::Pending
                },
                Poll::Ready,
            )
        }))
    }
}

/// A pasteboard that keeps the planted text of every seed it was handed. Two
/// clones share one list.
#[derive(Clone, Default)]
pub(crate) struct PastedSeedDouble(Arc<Mutex<Vec<String>>>);

impl PastedSeedDouble {
    /// The planted texts, in order.
    pub(crate) fn seen(&self) -> Vec<String> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl PastedSeed for PastedSeedDouble {
    fn clear_if_still_held(&self, seed: SecretText) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(seed.planted());
    }
}
