// SPDX-License-Identifier: AGPL-3.0-only
//! The temporary bundles of device linking at the node (ADR 0025 §2.6, card
//! PS-610): `PublishLinkingBundle`, `FetchLinkingBundle`, the `LinkingClose`
//! challenge and `CloseLinking`.
//!
//! **One store, memory only.** A live invitation is the verified bundle, the
//! prefix that published it and the moment the node took it (`received_at`,
//! ADR 0025 §2.6.3). Nothing is written to disk: a restart forgets every
//! bundle, every binding and every count, and `IntroService::new` deletes the
//! linking rows that could have survived (ADR 0025 §2.6.7).
//!
//! **Lifetime.** All times are the node's clock ([`Clock`], ND3), never
//! `created_at_ms` of the bundle: `FetchLinkingBundle` works in the invitation
//! window `[received_at, received_at + 120 s)`, the temporary queue stays bound
//! until `received_at + 120 s + 60 s`, and then the bundle, its prefix slot,
//! the binding and the blobs go (ADR 0025 §2.6.3, values LV1 and LV2). Expiry
//! is lazy: every linking request first deletes what has expired.
//!
//! **The limits (PS-616).** A source prefix holds a token bucket of publishes
//! (10 an hour, burst 5, `--linking-publish-per-hour` and
//! `--linking-publish-burst`), spent at step 6 whatever the later steps answer;
//! at most 2 live bundles per prefix; and at most
//! `floor(linking reserve / 256 KiB)` live bundles on the node. A bundle whose
//! derived account already has a stored `IdentityDoc` is `DENIED` at step 10.
//! The tracked buckets are bounded by `--max-incoming-connections` (ND5).
//!
//! **The gate.** Only a [`VerifiedLinkingBundle`] opens a binding: the publish
//! handler runs the order of ADR 0025 §2.6.1 (cheap structure and time first,
//! then lookups and caps, then the three signatures) and calls
//! [`IntroService::open_linking_queue`] only with the witness it got back. A
//! refusal stores nothing and binds nothing.
//!
//! **Private networks (ND1).** A node of a private network answers every
//! linking request with `DENIED`, keeps no state and issues no nonce
//! (ADR 0026 §1.2, ADR 0018 O8; ADR 0025 §2.14 as amended). The mode is an
//! internal setting of the node: [`LinkingMode::Public`] today, and PS-073
//! passes [`LinkingMode::Private`] when private networks exist.
//!
//! [`VerifiedLinkingBundle`]: pigeon_crypto::identity_records::linking_bundle::verified::VerifiedLinkingBundle

use std::{
    sync::{Arc, Mutex},
    time::UNIX_EPOCH,
};

use pigeon_crypto::{
    clock::Clock, identity_records::linking_bundle::verified::LINKING_DEVICE_ID,
    intro_queue_key::intro_queue_key,
};
use pigeon_proto::mailbox_v1::IntroQueueKey;

use crate::{
    challenge::ChallengeBook, intro::IntroService, mailbox_v1::replay::ReplayWindow, store::lock,
};

mod accounts;
mod close;
mod fetch;
mod limits;
mod publish;
mod rate;
#[cfg(test)]
mod rate_tests;
mod registry;

pub use accounts::{DirectoryStoredAccounts, StoredAccounts, StoredAccountsError};
pub use close::CloseOutcome;
pub use limits::LinkingLimits;
pub use publish::PublishOutcome;
use rate::PublishRates;
pub use rate::{PublishRate, PublishRateError};
use registry::{AccountKey, Registry};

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
    /// state and no nonce (ND1). Private networks arrive with PS-073.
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
    clock: Arc<dyn Clock>,
    window: ReplayWindow,
    challenges: Arc<ChallengeBook>,
    intro: Arc<IntroService>,
    mode: LinkingMode,
    accounts: Arc<dyn StoredAccounts>,
    /// The publish buckets of step 6. Never held together with `state`.
    rates: Mutex<PublishRates>,
    state: Mutex<Registry>,
}

impl LinkingService {
    /// A service with no live bundle.
    #[must_use]
    pub fn new(parts: LinkingParts) -> Self {
        Self {
            clock: parts.clock,
            window: parts.window,
            challenges: parts.challenges,
            intro: parts.intro,
            mode: parts.mode,
            accounts: parts.accounts,
            rates: Mutex::new(PublishRates::new(
                parts.limits.publish_rate,
                parts.limits.max_tracked_prefixes,
            )),
            state: Mutex::new(Registry::new(parts.limits.live_cap())),
        }
    }

    /// How many source prefixes have a publish bucket that is not full: never
    /// more than `max_tracked_prefixes` (ND5).
    #[must_use]
    pub fn tracked_publish_buckets(&self) -> usize {
        lock(&self.rates).tracked()
    }

    /// Whether this node answers the linking requests of ADR 0025 §2.5.
    #[must_use]
    pub const fn serves_linking(&self) -> bool {
        self.mode.serves()
    }

    /// The node's clock in milliseconds since the Unix epoch, `0` before 1970
    /// and never above `u64::MAX` (a clock far outside the representable range
    /// only makes every `created_at_ms` fall outside the window, which refuses
    /// the request).
    fn now_ms(&self) -> u64 {
        let since_epoch = self
            .clock
            .now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        u64::try_from(since_epoch.as_millis()).unwrap_or(u64::MAX)
    }

    /// Deletes every invitation whose grace ended, with its prefix slot, its
    /// queue binding and the queue's blobs (ADR 0025 §2.6.3), in one step under
    /// the registry lock: a racing publish or close sees the invitation either
    /// whole or gone, never an entry without its binding. Lock order is always
    /// registry, then intro.
    fn expire(&self, now_ms: u64) {
        lock(&self.rates).sweep(now_ms);
        let mut state = lock(&self.state);
        for account in state.take_expired(now_ms) {
            self.delete_queue(&account);
        }
    }

    /// Deletes what expired by the node's clock. The intro requests
    /// (`ReserveIntro`, `PutIntro`, `ReadIntro`) call it first, and every
    /// linking request does the same, so an expired invitation is never served
    /// and its binding never answers even between periodic sweeps (ADR 0025
    /// §2.6.3, "checked lazily on every linking and intro request").
    pub fn expire_due(&self) {
        self.expire(self.now_ms());
    }

    /// Deletes the blobs of the temporary queue of `account` and gives every
    /// writer's share back (ADR 0021 §2.7). A store failure is logged without
    /// the account or the prefix; the binding is already gone, so the queue is
    /// unreadable until the restart deletes the rows (ADR 0025 §2.6.7).
    fn delete_queue(&self, account: &AccountKey) {
        if let Err(error) = self.intro.close_linking_queue(account, LINKING_DEVICE_ID) {
            tracing::error!(%error, "cannot delete the blobs of a linking queue");
        }
    }
}

/// The queue key of the temporary intro queue of `account_id`: the subject of
/// a `LinkingClose` challenge and the key the binding uses (ADR 0025 §2.6.5).
fn linking_queue_key(account_id: &AccountKey) -> IntroQueueKey {
    intro_queue_key(account_id, LINKING_DEVICE_ID)
}

#[cfg(test)]
mod tests;
