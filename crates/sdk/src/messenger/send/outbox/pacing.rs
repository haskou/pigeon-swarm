// SPDX-License-Identifier: AGPL-3.0-only
//! The wait of an address of the outbox between two failed sends: how many tries failed in a row
//! and when the next is due. Held in memory for one open of the profile, so at every open every
//! address with a copy is due.

use std::{collections::HashMap, sync::Mutex};

/// The wait before the next attempt of one address: how many attempts failed in a row and when
/// the next is due, in milliseconds on the wall clock.
#[derive(Clone, Copy)]
struct Backoff {
    failures: u32,
    due_ms: u64,
}

/// What the messenger remembers of the addresses it sent to in this open of the profile: only the
/// backoff, in memory. Nothing is stored, so at every open every address with a copy is due.
pub(crate) struct OutboxPacing {
    waits: Mutex<HashMap<String, Backoff>>,
}

impl OutboxPacing {
    pub(crate) fn new() -> Self {
        Self {
            waits: Mutex::new(HashMap::new()),
        }
    }

    fn waits(&self) -> std::sync::MutexGuard<'_, HashMap<String, Backoff>> {
        self.waits
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Whether `address` may be tried at `now_ms`. A due time further away than `longest_ms` is a
    /// clock that moved back: it is due now, so no address waits for ever.
    pub(super) fn is_due(&self, address: &str, now_ms: u64, longest_ms: u64) -> bool {
        self.waits()
            .get(address)
            .is_none_or(|wait| wait.due_ms <= now_ms || wait.due_ms - now_ms > longest_ms)
    }

    /// The number of failures in a row of `address`.
    pub(super) fn failures(&self, address: &str) -> u32 {
        self.waits().get(address).map_or(0, |wait| wait.failures)
    }

    pub(super) fn failed(&self, address: &str, failures: u32, due_ms: u64) {
        self.waits()
            .insert(address.to_owned(), Backoff { failures, due_ms });
    }

    pub(super) fn cleared(&self, address: &str) {
        self.waits().remove(address);
    }

    /// Holds `address` back until `due_ms` at least, with its count of
    /// failures kept: the first try of a copy that must not go at once (an
    /// acknowledgement). A later due time already set stays.
    pub(in crate::messenger) fn hold_until(&self, address: &str, due_ms: u64) {
        let mut waits = self.waits();
        let wait = waits.entry(address.to_owned()).or_insert(Backoff {
            failures: 0,
            due_ms,
        });
        wait.due_ms = wait.due_ms.max(due_ms);
    }
}
