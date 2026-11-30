// SPDX-License-Identifier: AGPL-3.0-only
//! The timer port: [`Timer`], [`timeout`] and the native adapter
//! `TokioTimer` (ADR 0004 section 4 item 5).
//!
//! The port is for liveness only: a pause between retries and a bound on a
//! network wait. It is never a deadline authority: every deadline verdict is a
//! read of [`crate::monotonic::MonotonicClock`] before and after the await, so
//! a clock that stops during a suspend cannot extend one. `pigeon-crypto`
//! re-exports the port as `pigeon_crypto::clock::Timer`; the adapter is not
//! re-exported, so no domain crate can name it.

use crate::maybe_send::{MaybeSend, MaybeSync};
use std::future::{Future, poll_fn};
use std::pin::Pin;
use std::task::Poll;
use std::time::Duration;

/// The future of [`Timer::sleep`]: `Send` on native targets, not on `wasm32`,
/// where a browser executor cannot meet it.
///
/// The alias carries the target `cfg` because a non-auto trait cannot follow
/// `dyn`, so [`crate::maybe_send::MaybeSend`] cannot spell it.
#[cfg(not(target_arch = "wasm32"))]
pub type TimerSleep = Pin<Box<dyn Future<Output = ()> + Send + 'static>>;

/// The future of [`Timer::sleep`]: `Send` on native targets, not on `wasm32`,
/// where a browser executor cannot meet it.
#[cfg(target_arch = "wasm32")]
pub type TimerSleep = Pin<Box<dyn Future<Output = ()> + 'static>>;

/// A source of sleeps.
///
/// An implementation must not run the sleep before its first poll and must
/// complete it no earlier than the requested duration. The trait is not
/// sealed: it carries no deadline authority, so a crate test may implement it
/// with a scripted clock. Like [`TimerSleep`] it is `Send + Sync` on native
/// targets only, so a browser timer that holds a JS handle need not be either.
pub trait Timer: MaybeSend + MaybeSync {
    /// A future that completes once `duration` has passed on this timer's
    /// clock.
    fn sleep(&self, duration: Duration) -> TimerSleep;
}

/// Fails the `wasm32` build when `Timer` still requires `Send + Sync` there: an
/// `Rc` is neither.
#[cfg(target_arch = "wasm32")]
const _: () = {
    impl Timer for std::rc::Rc<()> {
        fn sleep(&self, _duration: Duration) -> TimerSleep {
            Box::pin(std::future::ready(()))
        }
    }
};

/// The time limit of [`timeout`] passed before its future completed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the time limit passed before the operation completed")]
pub struct Elapsed;

/// Runs `future` for at most `limit` on `timer`.
///
/// `future` is polled before the sleep on every wake-up, so a future that is
/// ready at its first poll wins even when `limit` is zero. The future is
/// dropped when the limit passes.
///
/// # Errors
///
/// [`Elapsed`] when the sleep completes before `future` does.
pub async fn timeout<F: Future>(
    timer: &dyn Timer,
    limit: Duration,
    future: F,
) -> Result<F::Output, Elapsed> {
    // Boxed so the future of a caller holds `future` once: an `async fn` holds
    // its argument and a local pinned from it side by side.
    let mut future = Box::pin(future);
    let mut sleep = timer.sleep(limit);
    poll_fn(move |context| {
        if let Poll::Ready(output) = future.as_mut().poll(context) {
            return Poll::Ready(Ok(output));
        }
        sleep.as_mut().poll(context).map(|()| Err(Elapsed))
    })
    .await
}

/// The [`Timer`] of the tokio runtime (native targets, feature `tokio-timer`).
///
/// It holds no state. Its clock is the tokio clock, which stops while the
/// device is suspended; that is acceptable because a timer is liveness only.
/// A sleep needs a running tokio runtime when first polled.
#[cfg(all(not(target_arch = "wasm32"), any(test, feature = "tokio-timer")))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TokioTimer;

#[cfg(all(not(target_arch = "wasm32"), any(test, feature = "tokio-timer")))]
impl Timer for TokioTimer {
    fn sleep(&self, duration: Duration) -> TimerSleep {
        Box::pin(async move { tokio::time::sleep(duration).await })
    }
}

#[cfg(test)]
#[cfg(not(target_arch = "wasm32"))]
mod tests {
    use std::future::{pending, ready};
    use std::task::{Context, Waker};
    use std::time::Instant;

    use super::*;

    /// A timer whose sleeps are already complete at their first poll.
    struct ExpiredTimer;

    impl Timer for ExpiredTimer {
        fn sleep(&self, _duration: Duration) -> TimerSleep {
            Box::pin(ready(()))
        }
    }

    /// A bound that fails the test instead of hanging when a mutant never
    /// completes.
    const HANG_BOUND: Duration = Duration::from_secs(5);

    fn requires_send_and_static<T: Send + 'static + ?Sized>() {}
    fn requires_send_and_sync<T: Send + Sync + ?Sized>() {}

    #[tokio::test]
    async fn a_ready_future_wins_over_an_expired_sleep_with_a_zero_limit() {
        let result = timeout(&ExpiredTimer, Duration::ZERO, ready(7_u8)).await;
        assert_eq!(result, Ok(7));
    }

    #[tokio::test]
    async fn a_pending_future_is_elapsed_when_the_sleep_is_expired() {
        let result = timeout(&ExpiredTimer, Duration::ZERO, pending::<u8>()).await;
        assert_eq!(result, Err(Elapsed));
    }

    #[tokio::test]
    async fn a_pending_future_is_elapsed_after_a_one_millisecond_limit() {
        let bounded = tokio::time::timeout(
            HANG_BOUND,
            timeout(&TokioTimer, Duration::from_millis(1), pending::<u8>()),
        )
        .await;
        assert_eq!(bounded, Ok(Err(Elapsed)));
    }

    #[tokio::test]
    async fn a_future_that_completes_after_its_first_poll_returns_its_output() {
        let (sender, receiver) = tokio::sync::oneshot::channel::<u8>();
        let sender_task = tokio::spawn(async move { sender.send(9) });
        let result = timeout(&TokioTimer, HANG_BOUND, receiver).await;
        assert_eq!(result, Ok(Ok(9)));
        assert_eq!(sender_task.await.ok(), Some(Ok(())));
    }

    #[tokio::test]
    async fn a_sleep_does_not_complete_before_its_duration() {
        let duration = Duration::from_millis(50);
        let started = Instant::now();
        TokioTimer.sleep(duration).await;
        assert!(started.elapsed() >= duration);
    }

    #[tokio::test]
    async fn a_sleep_of_the_maximum_duration_is_pending_without_a_panic() {
        let mut sleep = TokioTimer.sleep(Duration::MAX);
        let mut context = Context::from_waker(Waker::noop());
        assert!(sleep.as_mut().poll(&mut context).is_pending());
    }

    #[test]
    fn a_timer_is_send_and_sync_on_native_targets() {
        requires_send_and_sync::<dyn Timer>();
    }

    #[test]
    fn a_sleep_future_is_send_and_static_on_native_targets() {
        requires_send_and_static::<TimerSleep>();
    }
}
