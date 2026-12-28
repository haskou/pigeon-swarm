// SPDX-License-Identifier: AGPL-3.0-only
//! How the limits of stored bytes are shared between the networks of a node (ADR
//! 0038 section 2.4): each private network gets 1/8 of each limit and the public
//! network keeps the rest, which is at least half.
//!
//! The shares are fixed. With one common limit, "quota exceeded" in a private
//! network would tell its members that somebody else fills the node.

use std::num::NonZeroU64;

use pigeon_proto::identity_records::NetworkId;

use super::{Config, IdentityAdmissionError, PrivateNetwork};
use crate::{
    intro::{IntroLimits, IntroLimitsError, limits::MIN_BUDGET_BYTES},
    records::{
        MemberLimits,
        handle_entry::{HandleConfig, HandleConfigError},
        identity_doc::{IdentityAdmission, NetworkAdmission},
    },
    registry::AdmissionPolicy,
    store::{MIN_MAILBOX_BYTES, StoreLimits},
};

/// A private network gets this part of each limit of stored bytes.
const PRIVATE_SHARE_DIVISOR: u64 = 8;

/// The most private networks of a node: the public network keeps at least half.
const MAX_PRIVATE_NETWORKS: u64 = PRIVATE_SHARE_DIVISOR / 2;

/// The least intro budget of a node with a private network: the share of each network
/// is a whole budget and has its floor.
const MIN_SHARED_INTRO_BUDGET: u64 = MIN_BUDGET_BYTES * PRIVATE_SHARE_DIVISOR;

/// What a private network gets of `limit`.
const fn private_share(limit: u64) -> u64 {
    limit / PRIVATE_SHARE_DIVISOR
}

/// What the public network keeps of `limit` beside `networks` private ones.
const fn public_share(limit: u64, networks: u64) -> u64 {
    limit.saturating_sub(networks.saturating_mul(private_share(limit)))
}

/// Why the limits of a set of stores are refused. The text names the flag, never
/// a value that was given.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum SetLimitsError {
    /// The public network would keep less than half of the stored bytes.
    #[error(
        "--private-network must be given at most {MAX_PRIVATE_NETWORKS} times: each network gets \
         1/{PRIVATE_SHARE_DIVISOR} of the stored bytes and the public one keeps at least half"
    )]
    TooManyNetworks,
    /// The mailboxes of a private network would get less than their floor.
    #[error(
        "--private-max-mailboxes must be at most {largest}: a private network gets \
         1/{PRIVATE_SHARE_DIVISOR} of --max-total-bytes and each mailbox at least \
         {MIN_MAILBOX_BYTES} bytes of it"
    )]
    PrivateMailboxes {
        /// The largest number that is valid.
        largest: u64,
    },
    /// The share of the intro budget is under the floor of a budget.
    #[error(
        "--intro-budget-bytes (default: --max-total-bytes / 16, or this least value if that is \
         more) must be at least {MIN_SHARED_INTRO_BUDGET} bytes with --private-network: each \
         private network gets 1/{PRIVATE_SHARE_DIVISOR} of it"
    )]
    PrivateIntroBudget,
    /// The flags of the admission of new identities do not make a policy.
    #[error(transparent)]
    Identities(#[from] IdentityAdmissionError),
    /// An intro limit is refused.
    #[error(transparent)]
    Intro(#[from] IntroLimitsError),
    /// A limit of the username records is refused.
    #[error(transparent)]
    Handles(#[from] HandleConfigError),
}

/// The limits and the admission of one set of stores.
#[derive(Clone, Debug)]
pub struct SetLimits {
    /// The network of the set and who may bring an identity into it.
    pub identities: NetworkAdmission,
    /// The quota of the blobs.
    pub blobs: StoreLimits,
    /// Who may register a mailbox.
    pub registrations: AdmissionPolicy,
    /// The limits of the intro queues.
    pub intro: IntroLimits,
    /// The limits of the username records.
    pub handles: HandleConfig,
    /// The members that the node keeps in memory: only for a private network, whose
    /// requests need the proof of an account.
    pub members: Option<MemberLimits>,
}

impl Config {
    /// The number of private networks in the unit of the shares.
    fn private_count(&self) -> u64 {
        u64::try_from(self.private.count()).unwrap_or(u64::MAX)
    }

    /// `--max-total-bytes` less the shares of the private networks.
    fn public_total_bytes(&self) -> u64 {
        public_share(self.max_total_bytes, self.private_count())
    }

    /// `--intro-budget-bytes`, or its default: 1/16 of `--max-total-bytes`, raised to
    /// [`MIN_SHARED_INTRO_BUDGET`] with a private network. A default under the floor of
    /// a budget is not raised, so a node that small refuses to start with and without a
    /// private network.
    fn intro_budget_bytes(&self) -> u64 {
        self.intro.intro_budget_bytes.unwrap_or_else(|| {
            let part = IntroLimits::default_budget(self.max_total_bytes);
            if self.private_count() == 0 || part < MIN_BUDGET_BYTES {
                part
            } else {
                part.max(MIN_SHARED_INTRO_BUDGET)
            }
        })
    }

    /// The intro budget, when the node raised its default for a private network: the
    /// node takes more of the disk than 1/16 of `--max-total-bytes`, and its log says so.
    #[must_use]
    pub fn raised_intro_budget(&self) -> Option<u64> {
        let budget = self.intro_budget_bytes();
        let part = IntroLimits::default_budget(self.max_total_bytes);
        (self.intro.intro_budget_bytes.is_none() && budget > part).then_some(budget)
    }

    /// The quota of the public mailbox store. The mailbox slots are the ones of
    /// [`Self::admission_policy`], so the store divides its total the way the
    /// registry counts mailboxes.
    #[must_use]
    pub fn store_limits(&self) -> StoreLimits {
        StoreLimits {
            max_total_bytes: self.public_total_bytes(),
            max_blobs_per_mailbox: self.max_blobs_per_mailbox,
            mailbox_slots: self.admission_policy().max_mailboxes(),
        }
    }

    /// The limits of the public intro queues (ADR 0021 section 2.7), validated as
    /// a set against the network quota and the blobs per queue.
    ///
    /// # Errors
    /// [`IntroLimitsError`] naming the value that is refused;
    /// [`Config::validate`] refuses such a configuration before this is called.
    pub fn intro_limits(&self) -> Result<IntroLimits, IntroLimitsError> {
        let budget = public_share(self.intro_budget_bytes(), self.private_count());
        self.intro.limits(
            budget,
            self.intro
                .intro_linking_reserve_bytes
                .unwrap_or_else(|| IntroLimits::default_reserve(budget)),
            self.max_blobs_per_mailbox,
        )
    }

    /// The limits of the public set.
    ///
    /// # Errors
    /// [`SetLimitsError`] naming the flag that is refused; [`Config::validate`]
    /// refuses such a configuration before this is called.
    pub fn public_limits(&self) -> Result<SetLimits, SetLimitsError> {
        Ok(SetLimits {
            identities: NetworkAdmission::public(self.identity_admission.policy()?),
            blobs: self.store_limits(),
            registrations: self.admission_policy(),
            intro: self.intro_limits()?,
            handles: self.handles.config(self.public_total_bytes())?,
            members: None,
        })
    }

    /// The limits of the empty set, which answers for a network that is not there:
    /// the public ones with every admission closed. It stores nothing, so it takes
    /// no share.
    ///
    /// # Errors
    /// As [`Self::public_limits`].
    pub fn empty_limits(&self) -> Result<SetLimits, SetLimitsError> {
        let public = self.public_limits()?;
        Ok(SetLimits {
            identities: NetworkAdmission::public(IdentityAdmission::Closed),
            blobs: StoreLimits {
                mailbox_slots: None,
                ..public.blobs
            },
            registrations: AdmissionPolicy::Closed,
            ..public
        })
    }

    /// The limits of the set of `network`: its share of each limit of stored
    /// bytes, no first document from a client, and mailboxes with an admission
    /// token only. An open admission would answer a stranger with a success and
    /// tell that the node serves the network.
    ///
    /// # Errors
    /// [`SetLimitsError`] naming the flag that is refused; [`Config::validate`]
    /// refuses such a configuration before this is called.
    pub fn private_limits(&self, network: &PrivateNetwork) -> Result<SetLimits, SetLimitsError> {
        if self.private_count() > MAX_PRIVATE_NETWORKS {
            return Err(SetLimitsError::TooManyNetworks);
        }
        let total_bytes = private_share(self.max_total_bytes);
        let largest = total_bytes / MIN_MAILBOX_BYTES;
        let max_mailboxes = network.max_mailboxes();
        if max_mailboxes.is_some_and(|count| count.get() > largest) {
            return Err(SetLimitsError::PrivateMailboxes { largest });
        }
        Ok(SetLimits {
            identities: private_admission(network.id()),
            blobs: StoreLimits {
                max_total_bytes: total_bytes,
                max_blobs_per_mailbox: self.max_blobs_per_mailbox,
                mailbox_slots: max_mailboxes,
            },
            registrations: private_registrations(max_mailboxes),
            intro: self.private_intro_limits()?,
            handles: self.handles.config(total_bytes)?,
            members: Some(MemberLimits::NODE),
        })
    }

    /// The intro limits of a private network. Its linking reserve is the default
    /// part of its own budget: a private network serves no linking.
    fn private_intro_limits(&self) -> Result<IntroLimits, SetLimitsError> {
        let budget = private_share(self.intro_budget_bytes());
        if budget < MIN_BUDGET_BYTES {
            return Err(SetLimitsError::PrivateIntroBudget);
        }
        Ok(self.intro.limits(
            budget,
            IntroLimits::default_reserve(budget),
            self.max_blobs_per_mailbox,
        )?)
    }
}

/// A private network takes no first document from a client: its owner brings an
/// account in.
fn private_admission(network: &NetworkId) -> NetworkAdmission {
    NetworkAdmission::new(network.clone(), IdentityAdmission::Closed)
}

/// The mailbox admission of a private network: by token up to its quota, never
/// open.
fn private_registrations(max_mailboxes: Option<NonZeroU64>) -> AdmissionPolicy {
    max_mailboxes.map_or(AdmissionPolicy::Closed, |max_mailboxes| {
        AdmissionPolicy::Token { max_mailboxes }
    })
}

#[cfg(test)]
mod tests;
