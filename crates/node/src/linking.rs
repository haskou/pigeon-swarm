// SPDX-License-Identifier: AGPL-3.0-only
//! The temporary bundles of device linking at the node (ADR 0025 §2.6): `PublishLinkingBundle`,
//! `FetchLinkingBundle`, the `LinkingClose` challenge and `CloseLinking`.
//!
//! **One store, memory only.** A live invitation is the verified bundle, the prefix that
//! published it and the moment the node took it (`received_at`). A restart forgets every
//! bundle; `IntroService::new` deletes the linking rows that survived (§2.6.7). All times are
//! the node's [`Clock`], never the bundle's `created_at_ms`; expiry is lazy (§2.6.3).
//!
//! **The limits** (§2.6.6, R8): a token bucket of publishes per source prefix, at most 2 live
//! bundles per prefix, and a node-wide cap from the linking reserve, each bundle earmarking 256
//! KiB. **The gate:** only a [`VerifiedLinkingBundle`] opens a binding (§2.6.1). **Private
//! networks:** every linking request is `DENIED`, with no state and no nonce (ADR 0026 §1.2).
//!
//! [`VerifiedLinkingBundle`]:
//! pigeon_crypto::identity_records::linking_bundle::verified::VerifiedLinkingBundle

use std::sync::Arc;

use pigeon_crypto::{
    clock::Clock, identity_records::linking_bundle::verified::LINKING_DEVICE_ID,
    intro_queue_key::intro_queue_key,
};
use pigeon_proto::mailbox_v1::IntroQueueKey;

use crate::{
    challenge::ChallengeBook,
    intro::{IntroService, ports::PeriodicExpiry},
    mailbox_v1::replay::ReplayWindow,
    store::lock,
};

mod accounts;
mod close;
mod fetch;
mod lifetimes;
mod limits;
mod publish;
mod rate;
#[cfg(test)]
mod rate_tests;
mod registry;

pub use accounts::{DirectoryStoredAccounts, StoredAccounts, StoredAccountsError};
pub use close::CloseOutcome;
use lifetimes::Lifetimes;
pub use limits::LinkingLimits;
pub use publish::PublishOutcome;
use rate::PublishRates;
pub use rate::{PublishRate, PublishRateError};
use registry::AccountKey;

/// Whether this node serves the linking requests of ADR 0025 §2.5.
///
/// The mode is an internal node setting, not a wire flag and not a client
/// choice: a node of the public network serves linking, a node of a private
/// network refuses every linking request the same way a node without the
/// service does (`DENIED`), so the requester learns nothing it did not learn
/// from a node without the service (ND1, ADR 0026 §1.2, ADR 0018 O8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkingMode {
    /// A node of the public network: linking is served (ADR 0025 §2.14).
    Public,
    /// A node of a private network: every linking request is `DENIED`, no
    /// state and no nonce (ND1).
    Private,
}

impl LinkingMode {
    /// Whether a linking request is served in this mode.
    #[must_use]
    pub const fn serves(self) -> bool {
        matches!(self, Self::Public)
    }
}

/// The collaborators of a [`LinkingService`].
pub struct LinkingParts {
    /// The node's clock: the invitation and grace windows come from it, never
    /// from the bundle (ND3).
    pub clock: Arc<dyn Clock>,
    /// The node's challenge book; a `LinkingClose` nonce lives in it.
    pub challenges: Arc<ChallengeBook>,
    /// The intro queues: a publish binds one, a close or an expiry deletes it.
    pub intro: Arc<IntroService>,
    /// `W`, the window of `created_at_ms` around the node's clock. The node
    /// setting `--put-replay-window-secs` (1 to 300 s, default 300) tightens
    /// the spec value, never widens it (ND2).
    pub window: ReplayWindow,
    /// Whether linking is served at all (ND1).
    pub mode: LinkingMode,
    /// The accounts this node already holds an `IdentityDoc` for (step 10).
    pub accounts: Arc<dyn StoredAccounts>,
    /// The publish rate, the global cap and the room for rate buckets
    /// (ADR 0025 §2.6.6).
    pub limits: LinkingLimits,
}

/// The live linking bundles of one node (ADR 0025 §2.6). See the module
/// documentation.
pub struct LinkingService {
    /// What ends an invitation, shared with the periodic sweep of the node.
    lifetimes: Arc<Lifetimes>,
    window: ReplayWindow,
    challenges: Arc<ChallengeBook>,
    intro: Arc<IntroService>,
    mode: LinkingMode,
    accounts: Arc<dyn StoredAccounts>,
}

impl LinkingService {
    /// A service with no live bundle. It registers the end of its invitations
    /// with the periodic expiry of the intro service, so the node's timer
    /// reaches the end of a grace with no request (ADR 0025 §2.6.3).
    #[must_use]
    pub fn new(parts: LinkingParts) -> Self {
        let lifetimes = Arc::new(Lifetimes::new(
            parts.clock,
            Arc::clone(&parts.intro),
            PublishRates::new(parts.limits.publish_rate, parts.limits.max_tracked_prefixes),
            parts.limits.live_cap(),
        ));
        let sweep: Arc<dyn PeriodicExpiry> = lifetimes.clone();
        parts.intro.register_periodic_expiry(Arc::downgrade(&sweep));
        Self {
            lifetimes,
            window: parts.window,
            challenges: parts.challenges,
            intro: parts.intro,
            mode: parts.mode,
            accounts: parts.accounts,
        }
    }

    /// How many source prefixes have a publish bucket that is not full: never
    /// more than `max_tracked_prefixes` (ND5).
    #[must_use]
    pub fn tracked_publish_buckets(&self) -> usize {
        lock(&self.lifetimes.rates).tracked()
    }

    /// How many invitations are live right now, expired ones included until a
    /// request or the periodic sweep deletes them. A count and nothing else: it
    /// names no account and no prefix (ADR 0025 §2.6.7).
    #[must_use]
    pub fn live_invitations(&self) -> usize {
        lock(&self.lifetimes.state).live_count()
    }

    /// Whether this node answers the linking requests of ADR 0025 §2.5.
    #[must_use]
    pub const fn serves_linking(&self) -> bool {
        self.mode.serves()
    }

    /// Deletes what expired by the node's clock. The intro requests
    /// (`ReserveIntro`, `PutIntro`, `ReadIntro`) call it first, and every
    /// linking request does the same, so an expired invitation is never served
    /// and its binding never answers even between periodic sweeps (ADR 0025
    /// §2.6.3, "checked lazily on every linking and intro request").
    pub fn expire_due(&self) {
        self.lifetimes.expire(self.lifetimes.now_ms());
    }
}

/// The queue key of the temporary intro queue of `account_id`: the subject of
/// a `LinkingClose` challenge and the key the binding uses (ADR 0025 §2.6.5).
fn linking_queue_key(account_id: &AccountKey) -> IntroQueueKey {
    intro_queue_key(account_id, LINKING_DEVICE_ID)
}

#[cfg(test)]
mod tests;
