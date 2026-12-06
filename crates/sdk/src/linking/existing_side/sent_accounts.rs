// SPDX-License-Identifier: AGPL-3.0-only
//! The sender-side single use of a temporary id (ADR 0025 section 2.7, E7): a
//! device refuses a linking temporary id that it already provisioned, for
//! `120 s + grace + W`. A temporary id is never an `AccountId` (spec section
//! 3.13.7).
//!
//! In memory only. A restart forgets it, which is as safe as the node: the
//! invitation itself is gone from the node after the same window.

use std::{
    collections::HashMap,
    time::{Duration, SystemTime},
};

use pigeon_crypto::identity_records::linking_bundle::temporary_id::{
    LINKING_TEMPORARY_ID_LEN, LinkingTemporaryId,
};

use crate::linking::{BUNDLE_CLOCK_WINDOW, DELIVERY_GRACE, INVITATION_LIFETIME};

/// How long a provisioned temporary id is remembered: the invitation, its
/// grace and the clock window (ADR 0025 section 2.7, E7).
pub const SENT_ACCOUNT_MEMORY: Duration = Duration::from_secs(
    INVITATION_LIFETIME.as_secs() + DELIVERY_GRACE.as_secs() + BUNDLE_CLOCK_WINDOW.as_secs(),
);

/// The temporary ids this device provisioned lately.
#[derive(Default)]
pub struct SentAccounts {
    sent_at: HashMap<[u8; LINKING_TEMPORARY_ID_LEN], SystemTime>,
}

impl SentAccounts {
    /// Whether `temporary_id` was provisioned within [`SENT_ACCOUNT_MEMORY`]
    /// of `now`. Older entries are forgotten on the way.
    pub fn contains(&mut self, temporary_id: &LinkingTemporaryId, now: SystemTime) -> bool {
        self.forget_old(now);
        self.sent_at.contains_key(temporary_id.as_bytes())
    }

    /// Remembers that `temporary_id` was provisioned at `now`.
    pub fn record(&mut self, temporary_id: &LinkingTemporaryId, now: SystemTime) {
        self.forget_old(now);
        self.sent_at.insert(*temporary_id.as_bytes(), now);
    }

    fn forget_old(&mut self, now: SystemTime) {
        self.sent_at.retain(|_, sent| {
            now.duration_since(*sent)
                .map_or(true, |age| age < SENT_ACCOUNT_MEMORY)
        });
    }
}

#[cfg(test)]
mod tests {
    use pigeon_crypto::{
        clock::Clock, identity_records::linking_bundle::temporary::TemporaryIdentity,
    };

    use super::*;
    use crate::linking::test_support::manual_clock;

    fn temporary_id() -> LinkingTemporaryId {
        let clock = manual_clock();
        TemporaryIdentity::generate(clock.as_ref())
            .expect("temporary identity")
            .temporary_id()
    }

    #[test]
    fn a_recorded_temporary_id_is_remembered_until_the_window_ends() {
        let clock = manual_clock();
        let (mut sent, recorded, other) = (SentAccounts::default(), temporary_id(), temporary_id());
        let start = clock.now();
        assert!(!sent.contains(&recorded, start));
        sent.record(&recorded, start);
        assert!(sent.contains(&recorded, start));
        assert!(!sent.contains(&other, start));
        // The memory is the invitation, the grace and the clock window, 8 minutes
        // in all (ADR 0025 section 2.7, E7): remembered at 479 s, forgotten at 480 s.
        let memory = Duration::from_mins(8);
        assert!(sent.contains(&recorded, start + memory - Duration::from_secs(1)));
        assert!(!sent.contains(&recorded, start + memory));
    }

    #[test]
    fn a_clock_that_went_back_keeps_the_memory() {
        let clock = manual_clock();
        let (mut sent, recorded) = (SentAccounts::default(), temporary_id());
        let start = clock.now();
        sent.record(&recorded, start);
        assert!(sent.contains(&recorded, start - Duration::from_secs(3600)));
    }
}
