// SPDX-License-Identifier: AGPL-3.0-only
//! The request to close a handle, as the code that runs on its owner thread sees it (ADR 0028
//! section 2.9, "Shutdown and drop order"): the connector ends its requests at it, and a loop over
//! stored rows, or a walk that commits chunk by chunk, stops between two of them. The receiving side
//! only: a clone keeps no handle alive.

use std::{
    future::{pending, poll_fn},
    pin::pin,
    task::Poll,
};

use tokio::{sync::watch, task::yield_now};

/// Whether the handle this code works for closes. A [`Messenger`](crate::Messenger) with no handle
/// holds [`Closing::never`].
#[derive(Clone)]
pub(crate) struct Closing(Option<watch::Receiver<bool>>);

impl Closing {
    /// No handle: nothing ever asks for the end.
    pub(crate) const fn never() -> Self {
        Self(None)
    }

    /// The end is asked for when `requested` turns true or its sender, held by the handles, drops.
    pub(crate) const fn of(requested: watch::Receiver<bool>) -> Self {
        Self(Some(requested))
    }

    /// Whether the end was asked for, read now.
    pub(crate) fn is_requested(&self) -> bool {
        self.0
            .as_ref()
            .is_some_and(|requested| *requested.borrow() || requested.has_changed().is_err())
    }

    /// Completes when the end was asked for; never without a handle.
    ///
    /// Every poll reads the request itself. The signal is set first and reaches its waiters one
    /// after another, on the thread of the caller: without the read, a request to a node could end
    /// at the close while the cut of its command, polled right after it, still waits.
    pub(crate) async fn fired(&mut self) {
        let asked = self.clone();
        let Some(requested) = &mut self.0 else {
            return pending().await;
        };
        let mut told = pin!(requested.wait_for(|requested| *requested));
        poll_fn(|context| {
            if asked.is_requested() {
                return Poll::Ready(());
            }
            told.as_mut().poll(context).map(drop)
        })
        .await;
    }

    /// The point between two rows for one loop over stored rows.
    pub(crate) fn rows(&self) -> RowPoint {
        RowPoint {
            closing: self.clone(),
            passed: false,
        }
    }
}

/// Why a dial or a request ended with no answer of its node, or the opening of an answer before its
/// last blob.
#[derive(Debug, thiserror::Error)]
#[error("the account is being closed")]
pub(crate) struct AccountCloses;

/// The point of a loop that commits once for each stored row, asked before every row.
pub(crate) struct RowPoint {
    closing: Closing,
    /// Whether a row was let through before.
    passed: bool,
}

impl RowPoint {
    /// Whether the loop stops here: the rows it did not reach stay as they are and wait for the
    /// next open. Before each row but the first it yields once to the runtime, so what waits on
    /// the thread runs between two rows.
    pub(crate) async fn stops(&mut self) -> bool {
        if self.passed {
            yield_now().await;
        }
        self.passed = true;
        self.closing.is_requested()
    }
}

#[cfg(test)]
pub(crate) mod tests;
