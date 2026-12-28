// SPDX-License-Identifier: AGPL-3.0-only
//! The accepted notify streams of the node and their caps (ADR 0036 rule 5):
//! the one place that counts them and the one place that wakes or closes one.
//!
//! A stream is keyed by the mailbox, or the intro queue, it was authorised
//! for, in the set of stores that holds it (ADR 0038 section 2.2): the caps are
//! those of the node, and a landing in one set never wakes a stream of another.
//! The caps are checked in one step under one lock: a newer stream of a
//! key replaces the older, and counts as if the older were already gone, and it
//! replaces only when it is accepted. A landing sets the one flag of the stream
//! of its key and wakes it (rule 6); nothing is queued.

use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

use pigeon_proto::mailbox_id::MailboxId;
use tokio::sync::Notify;

use crate::{
    config::NotifyLimits,
    connection_gate::{Level, LevelCaps, SourceKeys, SourceLevels},
    store::lock,
};

/// What a notify stream is for: a mailbox, or the intro queue of one device.
/// The intro queue is named by the account and device of the subscribe, as the
/// request that writes to it names it.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum NoticeKey {
    /// The mailbox with this id.
    Mailbox(MailboxId),
    /// The intro queue of this device of this account.
    Intro {
        /// The account of the queue, as the 32 received bytes.
        account_id: [u8; 32],
        /// The device of the queue, 1 to 127 for any queue that exists.
        device_id: u8,
    },
}

/// Shows the kind and, for a mailbox, the four bytes its own `Debug` shows; an
/// account is never printed (a private link to its devices).
impl std::fmt::Debug for NoticeKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Mailbox(mailbox_id) => f.debug_tuple("Mailbox").field(mailbox_id).finish(),
            Self::Intro { device_id, .. } => f
                .debug_struct("Intro")
                .field("device_id", device_id)
                .finish_non_exhaustive(),
        }
    }
}

/// The flag and the wake-up of one accepted stream.
#[derive(Debug, Default)]
pub struct Signal {
    pending: AtomicBool,
    closed: AtomicBool,
    wake: Notify,
}

impl Signal {
    fn set_pending(&self) {
        self.pending.store(true, Ordering::Release);
        self.wake.notify_one();
    }

    fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.wake.notify_one();
    }

    /// Takes the notice flag: whether something landed since the last call.
    pub fn take_pending(&self) -> bool {
        self.pending.swap(false, Ordering::AcqRel)
    }

    /// Puts the notice flag back after it was taken and not written. No wake-up:
    /// the stream task that took it is the one that looks again.
    pub(super) fn restore_pending(&self) {
        self.pending.store(true, Ordering::Release);
    }

    /// Whether the node closed the stream (its authorisation ended or a newer
    /// stream replaced it).
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    /// Completes when a landing, a close or an earlier one that nobody has
    /// waited for sets the wake-up.
    pub(super) async fn woken(&self) {
        self.wake.notified().await;
    }
}

/// An accepted stream is over the cap of the node or of one level of its source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NoCapacity;

/// A key in the set of stores with this number.
type SetKey = (usize, NoticeKey);

struct Held {
    id: u64,
    source: SourceKeys,
    signal: Arc<Signal>,
}

#[derive(Default)]
struct HubState {
    next_id: u64,
    streams: HashMap<SetKey, Held>,
    /// The streams of each source prefix, at the base prefix, the `/48` and the `/32`.
    per_source: SourceLevels<u64>,
}

impl HubState {
    fn release(&mut self, source: SourceKeys) {
        self.per_source.subtract(Some(source), 1);
    }
}

struct Shared {
    limits: NotifyLimits,
    caps: LevelCaps,
    /// How many sets of stores have streams here.
    sets: AtomicUsize,
    state: Mutex<HubState>,
}

/// The accepted notify streams of one node, as one set of stores reaches them.
/// Cloning shares them.
#[derive(Clone)]
pub struct NotifyHub {
    shared: Arc<Shared>,
    set: usize,
}

impl NotifyHub {
    /// A hub with no stream and the caps of `limits`.
    #[must_use]
    pub fn new(limits: NotifyLimits) -> Self {
        Self {
            shared: Arc::new(Shared {
                limits,
                caps: limits.level_caps(),
                sets: AtomicUsize::new(1),
                state: Mutex::new(HubState::default()),
            }),
            set: 0,
        }
    }

    /// The same hub for another set of stores: under the same caps, with keys of
    /// its own.
    #[must_use]
    pub fn for_another_set(&self) -> Self {
        Self {
            shared: Arc::clone(&self.shared),
            set: self.shared.sets.fetch_add(1, Ordering::Relaxed),
        }
    }

    /// Accepts a stream for `key` from `source`, or says it does not fit. A stream
    /// already held for `key` is closed when this one is accepted and is counted as gone
    /// when the caps are checked, at the node and at each level whose key the two streams
    /// share, so a reconnecting holder at the cap does not wait for the dead-stream rule; a
    /// refused stream leaves the old one alone and charges no level.
    ///
    /// # Errors
    /// [`NoCapacity`] when the node holds its cap of streams or a level of `source` does.
    pub fn admit(&self, key: NoticeKey, source: SourceKeys) -> Result<Admitted, NoCapacity> {
        let limits = &self.shared.limits;
        let key = (self.set, key);
        let mut state = lock(&self.shared.state);
        // The older stream is counted as gone while the caps are checked, and put back when
        // the new one is refused.
        let replaced = state.streams.get(&key).map(|held| held.source);
        if let Some(older) = replaced {
            state.release(older);
        }
        let freed_from_node = usize::from(replaced.is_some());
        let node_is_full = state.streams.len() - freed_from_node >= limits.per_node();
        let charged = !node_is_full
            && state
                .per_source
                .try_add(Some(source), &self.shared.caps, 1)
                .is_ok();
        if !charged {
            if let Some(older) = replaced {
                state.per_source.charge(Some(older), |_, held| *held += 1);
            }
            return Err(NoCapacity);
        }
        let id = state.next_id;
        state.next_id += 1;
        let signal = Arc::new(Signal::default());
        let held = Held {
            id,
            source,
            signal: Arc::clone(&signal),
        };
        if let Some(old) = state.streams.insert(key, held) {
            old.signal.close();
        }
        Ok(Admitted {
            signal,
            place: Place {
                hub: self.clone(),
                key,
                id,
            },
        })
    }

    /// Sets the notice flag of the stream of `key`, if there is one. Called
    /// after the commit of what landed and after its answer is formed, so the
    /// writer's answer does not depend on a stream (ADR 0036 rule 7).
    pub fn landed(&self, key: &NoticeKey) {
        if let Some(held) = lock(&self.shared.state).streams.get(&(self.set, *key)) {
            held.signal.set_pending();
        }
    }

    /// Closes the stream of `key`, if there is one: its authorisation ended
    /// (ADR 0036 rule 8). The stream task ends and gives its place back.
    pub fn close(&self, key: &NoticeKey) {
        if let Some(held) = lock(&self.shared.state).streams.get(&(self.set, *key)) {
            held.signal.close();
        }
    }

    /// How many accepted streams the node holds.
    #[must_use]
    pub fn held(&self) -> usize {
        lock(&self.shared.state).streams.len()
    }

    /// How many accepted streams the base prefix of `source` holds.
    #[must_use]
    pub fn held_by(&self, source: SourceKeys) -> usize {
        self.held_at(source, Level::Base)
    }

    /// How many entries the tables of the base prefix, the `/48` and the `/32` hold (tests).
    #[cfg(test)]
    pub(crate) fn table_sizes(&self) -> [usize; 3] {
        lock(&self.shared.state).per_source.entries()
    }

    /// How many accepted streams `source` holds at `level`.
    #[must_use]
    pub(crate) fn held_at(&self, source: SourceKeys, level: Level) -> usize {
        let held = lock(&self.shared.state)
            .per_source
            .held_at(Some(source), level);
        usize::try_from(held).unwrap_or(usize::MAX)
    }
}

/// The place of an accepted stream: dropping it gives the place back, unless a
/// newer stream of the key replaced it already. No `Debug` of the key: it names
/// an account.
pub struct Place {
    hub: NotifyHub,
    key: SetKey,
    id: u64,
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut state = lock(&self.hub.shared.state);
        if state
            .streams
            .get(&self.key)
            .is_some_and(|held| held.id == self.id)
            && let Some(held) = state.streams.remove(&self.key)
        {
            state.release(held.source);
        }
    }
}

/// An accepted stream: its flag, and its place until it is dropped.
#[derive(Debug)]
pub struct Admitted {
    /// The flag and the wake-up of the stream.
    pub signal: Arc<Signal>,
    /// The place, given back when this is dropped.
    pub place: Place,
}

impl std::fmt::Debug for Place {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Place").finish_non_exhaustive()
    }
}
