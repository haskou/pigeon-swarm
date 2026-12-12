// SPDX-License-Identifier: AGPL-3.0-only
//! How the life of the owner thread is signalled: the shutdown request, which has its own channel
//! and never waits behind the command queue, and the end of the thread (ADR 0028 section 2.9,
//! "Shutdown and drop order").
//!
//! The end is signalled by a reaper thread that joins the owner thread first. The owner thread
//! cannot signal it from inside: when its body returns, the operating system thread still runs
//! the destructors of its thread-locals, and a C library that frees per-thread state there
//! (`OpenSSL` under `SQLCipher`) must not run beside the exit of the process.

use std::{io, thread};

use tokio::sync::watch;

use super::error::HandleError;

/// Where the owner thread is in its life.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Ended {
    /// The thread runs.
    Running,
    /// The thread was joined: it dropped the receivers, the messenger and the profile, and its
    /// thread-local destructors ran.
    Finished,
    /// The thread was joined after a panic, after unwinding dropped the same.
    Panicked,
}

/// The handle side: shared by every clone of the handle. When the last clone drops it, the sender
/// of the shutdown channel drops with it, which the owner thread reads as the request.
pub(super) struct Shared {
    shutdown: watch::Sender<bool>,
    ended: watch::Receiver<Ended>,
}

/// The owner side of the shutdown request.
pub(super) struct Shutdown(watch::Receiver<bool>);

/// The reaper's side of the end signal. It is sent only after the owner thread was joined, so
/// `Finished` also means that the profile and its file lock are gone.
pub(super) struct EndSignal(watch::Sender<Ended>);

/// The name of the reaper thread: fixed, as the one of the owner thread.
const REAPER_THREAD_NAME: &str = "pigeon-sdk-reaper";

/// The three ends of the life signals of one owner thread.
pub(super) fn lifecycle() -> (Shared, Shutdown, EndSignal) {
    let (shutdown_sender, shutdown_receiver) = watch::channel(false);
    let (ended_sender, ended_receiver) = watch::channel(Ended::Running);
    (
        Shared {
            shutdown: shutdown_sender,
            ended: ended_receiver,
        },
        Shutdown(shutdown_receiver),
        EndSignal(ended_sender),
    )
}

impl Shared {
    /// Asks the owner thread to end: it does not wait behind any queued command.
    pub(super) fn request_shutdown(&self) {
        self.shutdown.send_replace(true);
    }

    /// Waits until the owner thread ended.
    ///
    /// # Errors
    /// [`HandleError::ActorPanicked`] when it ended by a panic.
    pub(super) fn wait_ended(
        &self,
    ) -> impl Future<Output = Result<(), HandleError>> + Send + use<> {
        let mut ended = self.ended.clone();
        async move {
            let state = ended
                .wait_for(|state| *state != Ended::Running)
                .await
                .map(|state| *state);
            match state {
                Ok(Ended::Finished) => Ok(()),
                Ok(Ended::Panicked) => Err(HandleError::ActorPanicked),
                Ok(Ended::Running) | Err(_) => Err(HandleError::Closed),
            }
        }
    }
}

impl Shutdown {
    /// Whether shutdown was requested or the last handle was dropped, read now.
    pub(super) fn is_requested(&self) -> bool {
        *self.0.borrow() || self.0.has_changed().is_err()
    }

    /// Completes when shutdown was requested or the last handle was dropped.
    pub(super) async fn fired(&mut self) {
        let _ = self.0.wait_for(|requested| *requested).await;
    }
}

impl EndSignal {
    /// Starts the reaper thread: it joins `owner` and then signals the end, `Panicked` when the
    /// owner thread panicked (the payload is dropped unread). When the reaper cannot start, the
    /// signal drops unsent and a wait for the end reads [`HandleError::Closed`].
    ///
    /// # Errors
    /// The error of the operating system when the thread cannot start.
    pub(super) fn reap(self, owner: thread::JoinHandle<()>) -> io::Result<()> {
        thread::Builder::new()
            .name(REAPER_THREAD_NAME.to_owned())
            .spawn(move || {
                let state = if owner.join().is_err() {
                    Ended::Panicked
                } else {
                    Ended::Finished
                };
                self.0.send_replace(state);
            })
            .map(drop)
    }
}
