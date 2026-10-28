// SPDX-License-Identifier: AGPL-3.0-only
//! The sender-side single use of a temporary account (ADR 0025 section 2.7,
//! E7): a device refuses a temporary `AccountId` that it already provisioned,
//! for `120 s + grace + W`.
//!
//! In memory only. A restart forgets it, which is as safe as the node: the
//! invitation itself is gone from the node after the same window.

use std::{
    collections::HashMap,
    time::{Duration, SystemTime},
};

use pigeon_crypto::account::{ACCOUNT_ID_LEN, AccountId};

use super::{BUNDLE_CLOCK_WINDOW, DELIVERY_GRACE, INVITATION_LIFETIME};

/// How long a provisioned temporary account is remembered: the invitation, its
/// grace and the clock window (ADR 0025 section 2.7, E7).
pub const SENT_ACCOUNT_MEMORY: Duration = Duration::from_secs(
    INVITATION_LIFETIME.as_secs() + DELIVERY_GRACE.as_secs() + BUNDLE_CLOCK_WINDOW.as_secs(),
);

/// The temporary accounts this device provisioned lately.
#[derive(Default)]
pub struct SentAccounts {
    sent_at: HashMap<[u8; ACCOUNT_ID_LEN], SystemTime>,
}

impl SentAccounts {
    /// Whether `account` was provisioned within [`SENT_ACCOUNT_MEMORY`] of
    /// `now`. Older entries are forgotten on the way.
    pub fn contains(&mut self, account: &AccountId, now: SystemTime) -> bool {
        self.forget_old(now);
        self.sent_at.contains_key(account.as_bytes())
    }

    /// Remembers that `account` was provisioned at `now`.
    pub fn record(&mut self, account: &AccountId, now: SystemTime) {
        self.forget_old(now);
        self.sent_at.insert(*account.as_bytes(), now);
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

    fn account() -> AccountId {
        let clock = manual_clock();
        TemporaryIdentity::generate(clock.as_ref())
            .expect("temporary identity")
            .account_id()
    }

    #[test]
    fn the_memory_is_the_invitation_the_grace_and_the_window() {
        assert_eq!(SENT_ACCOUNT_MEMORY, Duration::from_secs(480));
    }

    #[test]
    fn a_recorded_account_is_remembered_until_the_window_ends() {
        let clock = manual_clock();
        let (mut sent, account, other) = (SentAccounts::default(), account(), account());
        let start = clock.now();
        assert!(!sent.contains(&account, start));
        sent.record(&account, start);
        assert!(sent.contains(&account, start));
        assert!(!sent.contains(&other, start));
        let last_second = start + SENT_ACCOUNT_MEMORY - Duration::from_secs(1);
        assert!(sent.contains(&account, last_second));
        assert!(!sent.contains(&account, start + SENT_ACCOUNT_MEMORY));
    }

    #[test]
    fn a_clock_that_went_back_keeps_the_memory() {
        let clock = manual_clock();
        let (mut sent, account) = (SentAccounts::default(), account());
        let start = clock.now();
        sent.record(&account, start);
        assert!(sent.contains(&account, start - Duration::from_secs(3600)));
    }
}
