// SPDX-License-Identifier: AGPL-3.0-only
//! Runs a libsignal future that must be ready on its first poll
//! (crate-private). libsignal's session functions are `async`, but every store
//! here is in memory and answers at once, so one poll with a no-op waker keeps
//! the API synchronous with no executor, also on `wasm32-unknown-unknown`; a
//! future that yields is a store bug, reported as an error instead of hanging.
//!
//! Constraint on every store behind [`run_ready`]: no async I/O (database,
//! file, network or channel). A `Pending` future is dropped and the call fails
//! with [`CryptoError::Internal`], which can leave libsignal's stores partly
//! updated. A persistent store keeps an in-memory image it flushes after the
//! call, or replaces this module with a real executor and an async session API;
//! it never puts awaiting I/O behind this function. Notes: ADR 0011 section
//! 2.6.8, `ready.rs`.

use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use crate::error::CryptoError;

/// Polls `future` once.
///
/// The future is dropped if it is not ready, which can leave the stores it
/// was writing to partly updated (see the module documentation).
///
/// # Errors
///
/// [`CryptoError::Internal`] if the future is not ready after one poll.
pub(crate) fn run_ready<F: Future>(future: F) -> Result<F::Output, CryptoError> {
    let mut future = pin!(future);
    let mut context = Context::from_waker(Waker::noop());
    match future.as_mut().poll(&mut context) {
        Poll::Ready(output) => Ok(output),
        Poll::Pending => Err(CryptoError::Internal),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A future that yields once before completing.
    struct YieldOnce(bool);

    impl Future for YieldOnce {
        type Output = u8;

        fn poll(mut self: std::pin::Pin<&mut Self>, context: &mut Context<'_>) -> Poll<u8> {
            if self.0 {
                Poll::Ready(7)
            } else {
                self.0 = true;
                context.waker().wake_by_ref();
                Poll::Pending
            }
        }
    }

    #[test]
    fn a_ready_future_returns_its_output() {
        assert_eq!(run_ready(async { 42_u8 }), Ok(42));
    }

    #[test]
    fn a_future_that_yields_is_reported_not_awaited() {
        assert_eq!(run_ready(YieldOnce(false)), Err(CryptoError::Internal));
    }
}
