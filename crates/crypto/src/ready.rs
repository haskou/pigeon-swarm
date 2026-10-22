// SPDX-License-Identifier: AGPL-3.0-only
//! Runs a libsignal future that must be ready on its first poll (crate-private).
//!
//! libsignal's session functions are `async`, but every store in this crate is
//! in memory and answers immediately, so the future completes without ever
//! yielding. Polling once with a no-op waker keeps the public API synchronous
//! and needs no executor, which also works on `wasm32-unknown-unknown`. A
//! future that does yield would be a bug in a store, reported as an error
//! instead of hanging.
//!
//! # Constraint on every store behind [`run_ready`]
//!
//! The stores must be synchronous: no async I/O (database, file, network or
//! channel) may sit behind them. [`run_ready`] polls once and drops the future
//! when it is `Pending`, so a store that awaits real I/O makes the call fail
//! with [`CryptoError::Internal`] and, because libsignal's functions write to
//! several stores as they go, the abandoned operation can leave the stores
//! partly updated (for example a ratchet advanced but the identity not saved).
//! The persistent store card must therefore either keep an in-memory image that
//! it flushes after the call, or replace this module with a real executor and
//! make the session API async; it must not put awaiting I/O behind this
//! function.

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
