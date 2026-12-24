// SPDX-License-Identifier: AGPL-3.0-only
//! What ends a call to a node before the node answers.
//!
//! The account worker does one call at a time, and a node can be silent for a
//! long time. So each of its node calls is raced against one of two signals:
//!
//! - *The backend is gone.* It ends a publication, a send of the kept records,
//!   the publication of a name, the lookup of an account and a restore, and
//!   nothing else ends them.
//! - *The check is not wanted any more.* It ends a check of a node: the person
//!   went back, or the app was locked, or the backend is gone.
//!
//! A signal is the drop of its [`Signal`]. A call that lost the race is dropped
//! where it stood and gives no answer. A call that ended first keeps its answer.
//!
//! The runtime of the worker belongs here too ([`Detached`]): the lookup of a
//! node name is a blocking task that nothing can cancel, so the end of the
//! runtime does not wait for it.

use std::pin::pin;

use tokio::runtime::Runtime;
use tokio::sync::watch;

/// The half that ends the calls: they end when it is dropped. No value is sent.
pub(super) struct Signal(watch::Sender<()>);

impl Signal {
    /// A signal that has not fired.
    pub(super) fn new() -> Self {
        Self(watch::Sender::new(()))
    }

    /// What a call is raced against.
    pub(super) fn end(&self) -> End {
        End(self.0.subscribe())
    }
}

/// The half that a call is raced against.
#[derive(Clone)]
pub(super) struct End(watch::Receiver<()>);

impl End {
    /// `true` once the signal was dropped.
    pub(super) fn has_come(&self) -> bool {
        self.0.has_changed().is_err()
    }

    /// The answer of `call`, or `None` when the signal was dropped first: then
    /// `call` is dropped too. A call whose signal is gone already never starts.
    /// An answer that is ready together with the signal counts.
    pub(super) async fn or<T>(&self, call: impl Future<Output = T>) -> Option<T> {
        if self.has_come() {
            return None;
        }
        let mut signal = self.0.clone();
        let mut call = pin!(call);
        tokio::select! {
            biased;
            answer = &mut call => Some(answer),
            // Nothing is ever sent, so this ends only at the drop.
            Err(_) = signal.changed() => None,
        }
    }
}

/// A runtime whose end waits for no blocking task. It belongs to the thread of
/// the worker and is dropped after the worker, which borrows it, also when the
/// worker panics.
pub(super) struct Detached(Option<Runtime>);

impl Detached {
    /// Takes `runtime`.
    pub(super) const fn new(runtime: Runtime) -> Self {
        Self(Some(runtime))
    }

    /// The runtime. There is one until the drop.
    pub(super) const fn runtime(&self) -> Option<&Runtime> {
        self.0.as_ref()
    }
}

impl Drop for Detached {
    fn drop(&mut self) {
        if let Some(runtime) = self.0.take() {
            runtime.shutdown_background();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::future::{pending, ready};
    use std::time::Duration;

    use super::*;

    /// Says that it was dropped.
    struct Told<'a>(&'a Cell<bool>);

    impl Drop for Told<'_> {
        fn drop(&mut self) {
            self.0.set(true);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_call_ends_with_its_answer_or_with_the_drop_of_the_signal() {
        let signal = Signal::new();
        let end = signal.end();
        assert_eq!(end.or(ready(7)).await, Some(7));
        assert!(!end.has_come());

        let dropped = Cell::new(false);
        let told = Told(&dropped);
        let silent = async move {
            let _told = told;
            pending::<u8>().await
        };
        let fires = async {
            tokio::time::sleep(Duration::from_secs(1)).await;
            drop(signal);
        };
        let (answer, ()) = tokio::join!(end.or(silent), fires);
        assert_eq!(answer, None);
        assert!(dropped.get(), "the call is dropped where it stood");
        assert!(end.has_come());
    }

    #[tokio::test]
    async fn a_call_whose_signal_is_gone_never_starts() {
        let end = Signal::new().end();
        let started = Cell::new(false);
        let call = async { started.set(true) };
        assert_eq!(end.or(call).await, None);
        assert!(!started.get());
    }

    #[tokio::test]
    async fn an_answer_that_comes_with_the_signal_counts() {
        let signal = Signal::new();
        let end = signal.end();
        let call = async move {
            drop(signal);
            7
        };
        assert_eq!(end.or(call).await, Some(7));
    }
}
