// SPDX-License-Identifier: AGPL-3.0-only
//! `FetchLinkingBundle` (ADR 0025 §2.6.4).
//!
//! A fetch is public to whoever knows the temporary account, changes nothing
//! and is never single-use: only the per-connection request bucket of the
//! protocol limits it (PS-128), because a racing observer who could spend the
//! fetch would lock the user's own device out.

use pigeon_proto::mailbox_v1::LinkingBundleBytes;

use super::{LinkingService, registry::AccountKey};
use crate::store::lock;

impl LinkingService {
    /// The bundle published for `account_id`, when its invitation window is
    /// open; `None` is `DENIED` (an unknown, expired or private account).
    #[must_use]
    pub fn fetch(&self, account_id: &AccountKey) -> Option<LinkingBundleBytes> {
        if !self.serves_linking() {
            return None;
        }
        let now_ms = self.lifetimes.now_ms();
        self.lifetimes.expire(now_ms);
        lock(&self.lifetimes.state).fetchable(account_id, now_ms)
    }
}
