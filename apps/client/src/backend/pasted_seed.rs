// SPDX-License-Identifier: AGPL-3.0-only
//! A pasted seed on its way to the platform call that clears the pasteboard if
//! it still holds the seed: the one place of the client that names
//! `pigeon_platform::pasted_secret::clear_if_still_held`.
//!
//! The platform call reads the pasteboard, and the program that owns the
//! pasteboard can keep it waiting without a bound. It runs on a thread of its
//! own that nothing joins, and at most one runs for each adapter: a second seed
//! is wiped where it arrives and does nothing.
//!
//! The one [`SecretText`] is moved from the caller to the thread and wiped when
//! the call returns, before another seed is taken, so an adapter never holds
//! two. Nothing is logged, answered or kept. The wipe does not run when the
//! process ends first.
//!
//! The account worker hands a seed over right after it was accepted
//! (`backend/worker.rs`), the chat runtime after the paper copy matched
//! (`backend/chat/paper.rs`), each with turns of its own. [`for_this_system`] is
//! the one place that decides whether the app does so at all.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use pigeon_platform::pasted_secret::{PastedClear, clear_if_still_held};
use zeroize::Zeroizing;

use super::own_thread::{Spawn, own_thread};
use crate::port::pasted_seed::PastedSeed;
use crate::secret::SecretText;

/// The name of the thread that clears.
const THREAD_NAME: &str = "pigeon-pasted-seed";

/// The call that clears the pasteboard if it still holds the text: the one of
/// the platform, or the one a test puts in its place.
type Clear = dyn Fn(&Zeroizing<String>) + Send + Sync;

/// Whether a call runs.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Turn {
    /// No call runs.
    Idle,
    /// A call runs.
    Running,
}

/// What the callers and the thread share.
struct Shared {
    /// Never held during the call that clears.
    turn: Mutex<Turn>,
    clear: Box<Clear>,
    spawn: Spawn,
}

impl Shared {
    fn turn(&self) -> MutexGuard<'_, Turn> {
        self.turn.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The pasteboard that the restore and the check of the paper copy hand an
/// accepted seed to on this system, or `None` where the app leaves a pasted copy
/// alone. The call and the words of the seed
/// field both come from this one value
/// ([`PastedCopy::of`](crate::port::pasted_seed::PastedCopy::of)).
#[must_use]
pub fn for_this_system() -> Option<Box<dyn PastedSeed>> {
    match PastedClear::CURRENT {
        PastedClear::Tried => Some(Box::new(PastedSeedClear::system())),
        PastedClear::NotTried => None,
    }
}

/// The system pasteboard for a pasted seed.
pub struct PastedSeedClear {
    shared: Arc<Shared>,
}

impl PastedSeedClear {
    /// The pasteboard of the system.
    #[must_use]
    pub fn system() -> Self {
        Self::over(clear_if_still_held, own_thread)
    }

    /// The same turns over the call `clear`, on the threads that `spawn`
    /// starts. `clear` gets the accepted text, lent for the length of the call.
    fn over(clear: impl Fn(&Zeroizing<String>) + Send + Sync + 'static, spawn: Spawn) -> Self {
        Self {
            shared: Arc::new(Shared {
                turn: Mutex::new(Turn::Idle),
                clear: Box::new(clear),
                spawn,
            }),
        }
    }
}

impl PastedSeed for PastedSeedClear {
    fn clear_if_still_held(&self, seed: SecretText) {
        {
            let mut turn = self.shared.turn();
            if *turn == Turn::Running {
                return;
            }
            *turn = Turn::Running;
        }
        let work = Work {
            seed,
            running: Running(Arc::clone(&self.shared)),
        };
        // When the thread does not start, the closure is dropped and with it
        // the work: the seed is wiped and nothing else happens.
        let _ = (self.shared.spawn)(
            THREAD_NAME,
            Box::new(move || {
                work.run(|seed, clear| clear(seed.wiping_text()));
            }),
        );
    }
}

/// The seed at work. The fields are dropped in this order on every way out (the
/// end of the call, a panic, a thread that did not start): the seed is wiped,
/// then the state is idle. `Held` is the seed; a test puts a value there that
/// sees its own drop.
struct Work<Held = SecretText> {
    seed: Held,
    running: Running,
}

impl<Held> Work<Held> {
    /// Makes the one call of this work and ends it.
    fn run(self, call: impl FnOnce(&Held, &Clear)) {
        call(&self.seed, self.running.0.clear.as_ref());
    }
}

/// A call runs. Dropping it sets the state to idle.
struct Running(Arc<Shared>);

impl Drop for Running {
    fn drop(&mut self) {
        *self.0.turn() = Turn::Idle;
    }
}

#[cfg(test)]
mod tests;
