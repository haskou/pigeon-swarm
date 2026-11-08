// SPDX-License-Identifier: AGPL-3.0-only
//! The plain values [`Config`] derives from its flags: rates, quotas, the
//! admission policy and the periods as [`Duration`]. Moved out of `config.rs`
//! unchanged to keep that file under the size limit (PS-974).

use std::{num::NonZeroU64, time::Duration};

use super::Config;
use crate::{
    challenge::ChallengeLimits, registration::AdmissionPolicy, request_limiter::RequestRate,
    store::StoreLimits,
};

impl Config {
    /// The request rate of one connection.
    #[must_use]
    pub const fn request_rate(&self) -> RequestRate {
        RequestRate {
            per_second: self.requests_per_second,
            burst: self.request_burst,
        }
    }

    /// The quota handed to the store. The mailbox slots are the ones of
    /// [`Self::admission_policy`], so the store divides its total the way the
    /// registry counts mailboxes.
    #[must_use]
    pub fn store_limits(&self) -> StoreLimits {
        StoreLimits {
            max_total_bytes: self.max_total_bytes,
            max_blobs_per_mailbox: self.max_blobs_per_mailbox,
            mailbox_slots: match self.admission_policy() {
                AdmissionPolicy::Open { max_mailboxes } => Some(max_mailboxes),
                AdmissionPolicy::Closed => None,
            },
        }
    }

    /// The limits of the read-challenge book.
    #[must_use]
    pub const fn challenge_limits(&self) -> ChallengeLimits {
        ChallengeLimits {
            ttl: Duration::from_secs(self.challenge_ttl_secs),
            max_outstanding: self.max_challenges,
            max_per_peer: self.max_challenges_per_peer,
        }
    }

    /// Who may register new mailboxes. [`AdmissionPolicy::Closed`] unless
    /// `--allow-new-mailboxes` and a valid `--max-mailboxes` are both given.
    #[must_use]
    pub fn admission_policy(&self) -> AdmissionPolicy {
        match self.max_mailboxes.and_then(NonZeroU64::new) {
            Some(max_mailboxes) if self.allow_new_mailboxes => {
                AdmissionPolicy::Open { max_mailboxes }
            }
            _ => AdmissionPolicy::Closed,
        }
    }

    /// Redial period as a [`Duration`].
    #[must_use]
    pub const fn redial_interval(&self) -> Duration {
        Duration::from_secs(self.redial_secs)
    }

    /// Time limit of one mailbox request as a [`Duration`].
    #[must_use]
    pub const fn request_timeout(&self) -> Duration {
        Duration::from_secs(self.request_timeout_secs)
    }

    /// Period of the health status refresh as a [`Duration`].
    #[must_use]
    pub const fn status_interval(&self) -> Duration {
        Duration::from_secs(self.status_interval_secs)
    }

    /// Idle connection timeout as a [`Duration`].
    #[must_use]
    pub const fn idle_connection_timeout(&self) -> Duration {
        Duration::from_secs(self.idle_timeout_secs)
    }
}
