// SPDX-License-Identifier: AGPL-3.0-only
//! The node's wall clock: the only place in this crate that reads the system
//! time.
//!
//! Everything that needs the time (challenge expiry, the health status) takes
//! a [`Clock`] from `pigeon-crypto`, so tests can set the time and no module
//! reads the system clock by itself. The adapter below is node-local because
//! the shared `SystemClock` (card PS-115, `pigeon-platform`) does not exist
//! yet; when it lands, `NodeClock` is replaced by it and this file is deleted
//! (ADR 0004 section 4).

use std::time::SystemTime;

use pigeon_crypto::clock::Clock;

/// Reads the operating-system clock.
#[derive(Debug, Default, Clone, Copy)]
pub struct NodeClock;

impl Clock for NodeClock {
    #[allow(
        clippy::disallowed_methods,
        reason = "the node is a native binary (spec section 2.2), never built for wasm32, where \
                  SystemTime::now panics; this is the only call site in the crate"
    )]
    fn now(&self) -> SystemTime {
        SystemTime::now()
    }
}

/// A clock the test moves by hand.
#[cfg(test)]
pub(crate) struct ManualClock(std::sync::Mutex<SystemTime>);

#[cfg(test)]
impl ManualClock {
    /// A clock showing `secs` seconds after the Unix epoch.
    pub(crate) fn at_unix_secs(secs: u64) -> Self {
        Self(std::sync::Mutex::new(
            std::time::UNIX_EPOCH + std::time::Duration::from_secs(secs),
        ))
    }

    pub(crate) fn advance(&self, by: std::time::Duration) {
        *self.0.lock().unwrap() += by;
    }

    pub(crate) fn set_back(&self, by: std::time::Duration) {
        *self.0.lock().unwrap() -= by;
    }
}

#[cfg(test)]
impl Clock for ManualClock {
    fn now(&self) -> SystemTime {
        *self.0.lock().unwrap()
    }
}

#[cfg(test)]
mod tests {
    use std::time::UNIX_EPOCH;

    use super::*;

    #[test]
    fn the_node_clock_reports_a_time_after_the_year_2020_that_does_not_go_back() {
        let first = NodeClock.now();
        let second = NodeClock.now();
        // 2020-01-01: a clock stuck at the epoch would hide a broken adapter.
        let seconds = first.duration_since(UNIX_EPOCH).unwrap().as_secs();
        assert!(seconds > 1_577_836_800);
        assert!(second >= first);
    }
}
